"""Structured JSON logging with secret redaction, request IDs, non-blocking ELK shipping, and SQLite fallback."""

import contextvars
from datetime import datetime, timedelta
import json
import os
import queue
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from observability.secrets import redact_dict, redact_text

request_id_ctx: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar("cloudguard_request_id", default=None)

_LEVEL_MAP = {
    "CRITICAL": "CRITICAL",
    "ERROR": "ERROR",
    "HIGH": "ERROR",
    "WARNING": "WARNING",
    "WARN": "WARNING",
    "MEDIUM": "WARNING",
    "INFO": "INFO",
    "LOW": "INFO",
    "DEBUG": "DEBUG",
}


def normalize_level(level: str) -> str:
    return _LEVEL_MAP.get((level or "INFO").strip().upper(), "INFO")

_ship_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue(maxsize=1000)
_worker_started = False
_worker_lock = threading.Lock()


def get_elasticsearch_url() -> str:
    return (os.getenv("ELASTICSEARCH_URL") or "").strip().rstrip("/")


def get_elasticsearch_index() -> str:
    return (os.getenv("ELASTICSEARCH_INDEX") or "cloudguard-logs").strip()


def get_logstash_url() -> str:
    return (os.getenv("LOGSTASH_URL") or "").strip().rstrip("/")


def get_kibana_url() -> str:
    return (os.getenv("KIBANA_URL") or "").strip().rstrip("/")


def _http_json(url: str, method: str = "GET", payload: Optional[Dict[str, Any]] = None, timeout: float = 2.0) -> Any:
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"

    es_user = os.getenv("ELASTICSEARCH_USERNAME")
    es_pass = os.getenv("ELASTICSEARCH_PASSWORD")
    if es_user and es_pass and get_elasticsearch_url() and url.startswith(get_elasticsearch_url()):
        import base64

        token = base64.b64encode(f"{es_user}:{es_pass}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"

    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else {}


def _ship_worker() -> None:
    while True:
        doc = _ship_queue.get()
        try:
            ls_url = get_logstash_url()
            es_url = get_elasticsearch_url()
            if ls_url:
                if ls_url.startswith("http://") or ls_url.startswith("https://"):
                    _http_json(ls_url, method="POST", payload=doc, timeout=1.5)
                elif ls_url.startswith("tcp://"):
                    host_port = ls_url[len("tcp://") :]
                    host, port_s = host_port.rsplit(":", 1)
                    with socket.create_connection((host, int(port_s)), timeout=1.5) as sock:
                        sock.sendall((json.dumps(doc) + "\n").encode("utf-8"))
            elif es_url:
                idx = f"{get_elasticsearch_index()}-{datetime.utcnow().strftime('%Y.%m.%d')}"
                _http_json(f"{es_url}/{idx}/_doc", method="POST", payload=doc, timeout=1.5)
        except Exception:
            # Never crash API worker if ELK is down; log remains persisted in SQLite.
            pass
        finally:
            _ship_queue.task_done()


def _ensure_ship_worker() -> None:
    global _worker_started
    if _worker_started:
        return
    with _worker_lock:
        if not _worker_started:
            t = threading.Thread(target=_ship_worker, name="cloudguard-elk-shipper", daemon=True)
            t.start()
            _worker_started = True


def emit_log(
    db,
    *,
    event_type: str,
    message: str,
    category: str = "application",
    level: str = "INFO",
    service: str = "cloudguard-api",
    actor_email: str = "system",
    method: Optional[str] = None,
    path: Optional[str] = None,
    status_code: Optional[int] = None,
    latency_ms: Optional[float] = None,
    client_ip: Optional[str] = None,
    request_id: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
) -> None:
    """Persist redacted structured log in SQLite and enqueue async delivery to Logstash/Elasticsearch."""
    now = datetime.utcnow()
    norm_level = normalize_level(level)
    safe_message = redact_text(message)
    safe_details = redact_dict(details) if details else {}
    safe_details_str = json.dumps(safe_details) if safe_details else None
    rid = request_id or request_id_ctx.get()

    if db is not None:
        try:
            from models import SystemLog

            db.add(
                SystemLog(
                    timestamp=now,
                    request_id=rid,
                    level=norm_level,
                    category=category,
                    event_type=event_type,
                    service=service,
                    actor_email=redact_text(actor_email),
                    method=method,
                    path=path,
                    status_code=status_code,
                    latency_ms=latency_ms,
                    client_ip=client_ip,
                    message=safe_message,
                    details_json=safe_details_str,
                )
            )
            db.commit()
        except Exception:
            db.rollback()

    if get_logstash_url() or get_elasticsearch_url():
        _ensure_ship_worker()
        doc = {
            "@timestamp": now.isoformat() + "Z",
            "request_id": rid,
            "level": norm_level,
            "severity": norm_level,
            "category": category,
            "event_type": event_type,
            "service": service,
            "actor_email": redact_text(actor_email),
            "method": method,
            "path": path,
            "status_code": status_code,
            "latency_ms": latency_ms,
            "client_ip": client_ip,
            "message": safe_message,
            "details": safe_details,
        }
        try:
            _ship_queue.put_nowait(doc)
        except queue.Full:
            pass


def check_elk_status() -> Dict[str, Any]:
    es_url = get_elasticsearch_url()
    ls_url = get_logstash_url()
    kb_url = get_kibana_url()

    # Elasticsearch
    if not es_url:
        es_status = {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "url": None,
            "detail": "ELASTICSEARCH_URL not set. Using SQLite structured logs fallback.",
        }
    else:
        try:
            data = _http_json(f"{es_url}/_cluster/health", timeout=2.0)
            cluster_state = (data or {}).get("status", "unknown")
            es_status = {
                "configured": True,
                "connected": cluster_state in {"green", "yellow"},
                "status": "connected" if cluster_state in {"green", "yellow"} else "degraded",
                "cluster_status": cluster_state,
                "url": es_url,
                "detail": f"Elasticsearch cluster status: {cluster_state}.",
            }
        except Exception as exc:
            es_status = {
                "configured": True,
                "connected": False,
                "status": "unreachable",
                "url": es_url,
                "detail": f"Elasticsearch unreachable: {exc}",
            }

    # Logstash
    if not ls_url:
        ls_status = {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "url": None,
            "detail": "LOGSTASH_URL not set. Pipeline config ready in monitoring/logstash/.",
        }
    else:
        reachable = False
        err_msg = ""
        try:
            if ls_url.startswith("tcp://"):
                host, port_s = ls_url[len("tcp://") :].rsplit(":", 1)
                with socket.create_connection((host, int(port_s)), timeout=1.5):
                    reachable = True
            else:
                parsed = urllib.parse.urlparse(ls_url)
                host = parsed.hostname or "localhost"
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
                with socket.create_connection((host, port), timeout=1.5):
                    reachable = True
        except Exception as exc:
            err_msg = str(exc)

        ls_status = {
            "configured": True,
            "connected": reachable,
            "status": "connected" if reachable else "unreachable",
            "url": ls_url,
            "detail": "Logstash ingest port reachable." if reachable else f"Logstash unreachable: {err_msg}",
        }

    # Kibana
    if not kb_url:
        kb_status = {
            "configured": False,
            "connected": False,
            "status": "not_configured",
            "url": None,
            "detail": "KIBANA_URL not set. Compose config ready in monitoring/kibana/.",
        }
    else:
        try:
            data = _http_json(f"{kb_url}/api/status", timeout=2.0)
            overall = ((data or {}).get("status") or {}).get("overall") or {}
            level = overall.get("level", "unknown")
            kb_status = {
                "configured": True,
                "connected": level in {"available", "ok"},
                "status": "connected" if level in {"available", "ok"} else "degraded",
                "url": kb_url,
                "detail": f"Kibana status: {level}.",
            }
        except Exception as exc:
            kb_status = {
                "configured": True,
                "connected": False,
                "status": "unreachable",
                "url": kb_url,
                "detail": f"Kibana unreachable: {exc}",
            }

    return {
        "elasticsearch": es_status,
        "logstash": ls_status,
        "kibana": kb_status,
    }


def _classify_audit_action(action: str) -> str:
    act = (action or "").upper()
    if any(k in act for k in ("LOGIN", "LOGOUT", "AUTH", "USER_REGISTERED")):
        return "authentication"
    if any(k in act for k in ("ALERT", "POLICY", "DENY", "SCAN", "FINDING", "USER_DELETED")):
        return "security"
    if "SYSTEM" in act or "SERVER" in act:
        return "server"
    return "application"


def _query_elasticsearch(
    search: Optional[str],
    severity: Optional[str],
    category: Optional[str],
    service: Optional[str],
    request_id: Optional[str],
    minutes: Optional[int],
    start_iso: Optional[str],
    end_iso: Optional[str],
    limit: int,
    offset: int,
) -> Optional[Dict[str, Any]]:
    es_url = get_elasticsearch_url()
    if not es_url:
        return None
    must: List[Dict[str, Any]] = []
    if search:
        must.append(
            {
                "multi_match": {
                    "query": search,
                    "fields": ["message", "event_type", "actor_email", "path", "service", "request_id"],
                }
            }
        )
    if severity:
        must.append({"term": {"severity.keyword": normalize_level(severity)}})
    if category:
        must.append({"term": {"category.keyword": category}})
    if service:
        must.append({"term": {"service.keyword": service}})
    if request_id:
        must.append({"term": {"request_id.keyword": request_id}})
    if start_iso or end_iso:
        rng: Dict[str, Any] = {}
        if start_iso:
            rng["gte"] = start_iso
        if end_iso:
            rng["lte"] = end_iso
        must.append({"range": {"@timestamp": rng}})
    elif minutes:
        must.append({"range": {"@timestamp": {"gte": f"now-{minutes}m"}}})

    query_body = {
        "from": offset,
        "size": limit,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": must}} if must else {"match_all": {}},
    }
    try:
        idx = f"{get_elasticsearch_index()}-*"
        res = _http_json(f"{es_url}/{idx}/_search", method="POST", payload=query_body, timeout=2.5)
        hits_obj = (res or {}).get("hits", {})
        total_val = hits_obj.get("total", {})
        total = total_val.get("value", 0) if isinstance(total_val, dict) else int(total_val or 0)
        items = []
        for h in hits_obj.get("hits", []):
            src = h.get("_source", {})
            items.append(
                {
                    "id": h.get("_id"),
                    "request_id": src.get("request_id"),
                    "timestamp": src.get("@timestamp"),
                    "event_type": src.get("event_type", "LOG"),
                    "category": src.get("category", "application"),
                    "service": src.get("service", "cloudguard-api"),
                    "user": src.get("actor_email", "system"),
                    "resource": src.get("path") or src.get("service") or "-",
                    "decision": src.get("decision") or (str(src["status_code"]) if src.get("status_code") else "-"),
                    "severity": normalize_level(src.get("severity") or src.get("level") or "INFO"),
                    "status_code": src.get("status_code"),
                    "latency_ms": src.get("latency_ms"),
                    "method": src.get("method"),
                    "description": redact_text(src.get("message", "")),
                    "source": "elasticsearch",
                    "is_demo": False,
                    "details": redact_dict(src.get("details") or {}),
                }
            )
        return {"data_source": "elasticsearch", "data_mode": "live", "is_demo": False, "elk_connected": True, "total": total, "items": items}
    except Exception:
        return None


def _parse_iso(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        return datetime.fromisoformat(val.replace("Z", "+00:00")).replace(tzinfo=None)
    except Exception:
        return None


def query_logs(
    db,
    *,
    search: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    service: Optional[str] = None,
    request_id: Optional[str] = None,
    minutes: Optional[int] = None,
    start_iso: Optional[str] = None,
    end_iso: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> Dict[str, Any]:
    """Query Elasticsearch when reachable; otherwise combine real SystemLog + AuditLog rows from SQLite."""
    es_res = _query_elasticsearch(search, severity, category, service, request_id, minutes, start_iso, end_iso, limit, offset)
    if es_res is not None:
        return es_res

    from models import AuditLog, SystemLog

    start_dt = _parse_iso(start_iso) or (datetime.utcnow() - timedelta(minutes=minutes) if minutes else None)
    end_dt = _parse_iso(end_iso)
    sev_norm = normalize_level(severity) if severity else ""
    cat_norm = (category or "").strip().lower()
    svc_norm = (service or "").strip().lower()
    rid_norm = (request_id or "").strip().lower()
    search_norm = (search or "").strip().lower()

    combined: List[Dict[str, Any]] = []

    sys_q = db.query(SystemLog)
    if start_dt:
        sys_q = sys_q.filter(SystemLog.timestamp >= start_dt)
    if end_dt:
        sys_q = sys_q.filter(SystemLog.timestamp <= end_dt)
    for row in sys_q.order_by(SystemLog.timestamp.desc()).limit(500).all():
        details_obj = {}
        if row.details_json:
            try:
                details_obj = json.loads(row.details_json)
            except Exception:
                details_obj = {"raw": row.details_json}
        combined.append(
            {
                "id": f"sys-{row.id}",
                "request_id": row.request_id,
                "timestamp": row.timestamp.isoformat(),
                "event_type": row.event_type,
                "category": row.category,
                "service": row.service,
                "user": row.actor_email,
                "resource": row.path or row.service,
                "decision": str(row.status_code) if row.status_code else "-",
                "severity": normalize_level(row.level),
                "status_code": row.status_code,
                "latency_ms": row.latency_ms,
                "method": row.method,
                "description": row.message,
                "source": "sqlite_system_logs",
                "is_demo": False,
                "details": redact_dict(details_obj),
            }
        )

    audit_q = db.query(AuditLog)
    if start_dt:
        audit_q = audit_q.filter(AuditLog.created_at >= start_dt)
    if end_dt:
        audit_q = audit_q.filter(AuditLog.created_at <= end_dt)
    for row in audit_q.order_by(AuditLog.created_at.desc()).limit(500).all():
        combined.append(
            {
                "id": f"aud-{row.id}",
                "request_id": None,
                "timestamp": row.created_at.isoformat(),
                "event_type": row.action,
                "category": _classify_audit_action(row.action),
                "service": "cloudguard-audit",
                "user": row.actor_email,
                "resource": row.resource,
                "decision": row.decision or "-",
                "severity": normalize_level(row.severity),
                "status_code": None,
                "latency_ms": None,
                "method": None,
                "description": redact_text(row.details),
                "source": "sqlite_audit_logs",
                "is_demo": False,
                "details": {},
            }
        )

    filtered: List[Dict[str, Any]] = []
    for item in combined:
        if sev_norm and item["severity"] != sev_norm:
            continue
        if cat_norm and item["category"].lower() != cat_norm:
            continue
        if svc_norm and (item.get("service") or "").lower() != svc_norm:
            continue
        if rid_norm and (item.get("request_id") or "").lower() != rid_norm:
            continue
        if search_norm:
            hay = f"{item['event_type']} {item['user']} {item['resource']} {item['description']} {item['category']} {item.get('service', '')} {item.get('request_id') or ''}".lower()
            if search_norm not in hay:
                continue
        filtered.append(item)

    filtered.sort(key=lambda x: x["timestamp"] or "", reverse=True)
    total = len(filtered)
    page = filtered[offset : offset + limit]
    return {
        "data_source": "sqlite_audit_logs_fallback",
        "data_mode": "live",
        "is_demo": False,
        "elk_connected": False,
        "total": total,
        "items": page,
    }


def summarize_logs(db, minutes: int = 1440) -> Dict[str, Any]:
    res = query_logs(db, minutes=minutes, limit=1000, offset=0)
    by_category: Dict[str, int] = {}
    by_severity: Dict[str, int] = {}
    api_errors = 0
    auth_failures = 0
    security_events = 0

    for item in res["items"]:
        cat = item.get("category") or "application"
        sev = item.get("severity") or "Info"
        by_category[cat] = by_category.get(cat, 0) + 1
        by_severity[sev] = by_severity.get(sev, 0) + 1
        if cat in {"api_error", "failed_request"}:
            api_errors += 1
        if item.get("event_type") == "LOGIN_FAILED":
            auth_failures += 1
        if cat == "security":
            security_events += 1

    return {
        "data_source": res["data_source"],
        "elk_connected": res["elk_connected"],
        "window_minutes": minutes,
        "total": res["total"],
        "api_errors": api_errors,
        "auth_failures": auth_failures,
        "security_events": security_events,
        "by_category": by_category,
        "by_severity": by_severity,
    }
