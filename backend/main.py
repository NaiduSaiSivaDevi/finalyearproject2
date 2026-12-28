from contextlib import asynccontextmanager
import logging
import os
import sys
import threading
import time
import uuid

# Ensure sibling modules inside backend/ resolve when imported from the repo root (e.g. on Vercel)
_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

if not logging.getLogger().handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logger = logging.getLogger("cloudguard.main")

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect, text

from database import Base, SessionLocal, engine
from observability.alerting import evaluate_alert_rules
from observability.elk_logger import emit_log, request_id_ctx
from observability.metrics import (
    capture_snapshot,
    get_api_stats,
    get_system_metrics,
    record_http_request,
    request_started,
)
from routes import (
    auth_routes,
    dashboard_routes,
    observability_routes,
    ops_routes,
    policy_routes,
    provider_routes,
    scanner_routes,
)
from services.seed import seed_initial_data

_db_initialized = False


def _apply_safe_migrations() -> None:
    """Add new nullable columns to pre-existing tables without deleting any data."""
    try:
        insp = inspect(engine)
        if "system_logs" in insp.get_table_names():
            cols = {c["name"] for c in insp.get_columns("system_logs")}
            if "request_id" not in cols:
                with engine.begin() as conn:
                    conn.execute(text("ALTER TABLE system_logs ADD COLUMN request_id VARCHAR(64)"))
    except Exception:
        logger.exception("Non-fatal schema migration check failed")


def init_database() -> bool:
    """Create tables and seed default accounts/policies without crashing app import on transient DB errors."""
    global _db_initialized
    if _db_initialized:
        return True
    try:
        Base.metadata.create_all(bind=engine)
        _apply_safe_migrations()
        with SessionLocal() as db:
            seed_initial_data(db)
        _db_initialized = True
        return True
    except Exception:
        logger.exception("Database initialization failed; will retry on lifespan startup")
        return False


init_database()

_sampler_stop = threading.Event()


def _metrics_sampler_loop() -> None:
    interval = max(10, int(os.getenv("METRICS_SAMPLE_INTERVAL_SEC") or "30"))
    while not _sampler_stop.is_set():
        with SessionLocal() as db:
            try:
                capture_snapshot(db=db)
                bundle = {**get_system_metrics(), **get_api_stats()}
                evaluate_alert_rules(db, bundle)
            except Exception:
                pass
        _sampler_stop.wait(interval)


@asynccontextmanager
async def lifespan(_: FastAPI):
    _sampler_stop.clear()
    init_database()
    try:
        with SessionLocal() as db:
            emit_log(
                db,
                event_type="SERVER_STARTED",
                message="CloudGuard Zero Trust API started with observability middleware enabled.",
                category="server",
                level="Info",
            )
            capture_snapshot(db=db)
    except Exception:
        logger.exception("Non-fatal startup telemetry error")
    if not os.getenv("VERCEL"):
        sampler = threading.Thread(target=_metrics_sampler_loop, name="cloudguard-metrics-sampler", daemon=True)
        sampler.start()
    yield
    _sampler_stop.set()


app = FastAPI(
    title="CloudGuard — Cloud Access Misconfiguration & Zero Trust API",
    version="1.1.0",
    lifespan=lifespan,
)


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Check server logs for details."},
    )

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ObservabilityMiddleware:
    """Pure ASGI middleware for request IDs, Prometheus telemetry, and redacted error logging."""

    def __init__(self, asgi_app):
        self.app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        if path in {"/metrics", "/favicon.ico"}:
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        client = scope.get("client")
        client_ip = client[0] if client else None

        incoming_rid = None
        for k, v in scope.get("headers", []):
            if k.lower() == b"x-request-id":
                incoming_rid = v.decode("latin-1", errors="ignore").strip()[:64]
                break
        request_id = incoming_rid or uuid.uuid4().hex[:16]
        token = request_id_ctx.set(request_id)

        t0 = time.perf_counter()
        status_code = 500
        request_started()

        async def send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message.get("status", 500)
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            elapsed = time.perf_counter() - t0
            record_http_request(method, path, 500, elapsed)
            try:
                with SessionLocal() as db:
                    emit_log(
                        db,
                        event_type="UNHANDLED_EXCEPTION",
                        message=f"Unhandled error on {method} {path}: {exc}",
                        category="api_error",
                        level="CRITICAL",
                        method=method,
                        path=path,
                        status_code=500,
                        latency_ms=round(elapsed * 1000.0, 2),
                        client_ip=client_ip,
                        request_id=request_id,
                    )
            except Exception:
                logger.exception("Failed to persist exception telemetry log")
            raise
        else:
            elapsed = time.perf_counter() - t0
            record_http_request(method, path, status_code, elapsed)
            if status_code >= 400:
                cat = "authorization" if status_code in (401, 403) else ("api_error" if status_code >= 500 else "failed_request")
                lvl = "ERROR" if status_code >= 500 else "WARNING"
                ev = "UNAUTHORIZED_ACCESS" if status_code == 401 else ("FORBIDDEN_ACCESS" if status_code == 403 else ("HTTP_ERROR" if status_code >= 500 else "REQUEST_FAILED"))
                try:
                    with SessionLocal() as db:
                        emit_log(
                            db,
                            event_type=ev,
                            message=f"{method} {path} returned HTTP {status_code} in {round(elapsed * 1000.0, 2)}ms.",
                            category=cat,
                            level=lvl,
                            method=method,
                            path=path,
                            status_code=status_code,
                            latency_ms=round(elapsed * 1000.0, 2),
                            client_ip=client_ip,
                            request_id=request_id,
                        )
                except Exception:
                    logger.warning("Failed to persist HTTP %s telemetry log for %s", status_code, path)
        finally:
            request_id_ctx.reset(token)


app.add_middleware(ObservabilityMiddleware)


app.include_router(auth_routes.router)
app.include_router(dashboard_routes.router)
app.include_router(provider_routes.router)
app.include_router(scanner_routes.router)
app.include_router(policy_routes.router)
app.include_router(ops_routes.router)
app.include_router(observability_routes.router)


@app.get("/")
def root():
    return {
        "service": "CloudGuard Zero Trust API",
        "docs": "/docs",
        "metrics": "/metrics",
        "health": "/api/monitoring/health",
    }
