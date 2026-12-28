from contextlib import asynccontextmanager
import os
import sys
import threading
import time

# Ensure sibling modules inside backend/ resolve when imported from the repo root (e.g. on Vercel)
_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if _BACKEND_DIR not in sys.path:
    sys.path.insert(0, _BACKEND_DIR)

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from database import Base, SessionLocal, engine
from observability.alerting import evaluate_alert_rules
from observability.elk_logger import emit_log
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

# Initialize SQLite tables and seed default DEMO MODE records
Base.metadata.create_all(bind=engine)
with SessionLocal() as db:
    seed_initial_data(db)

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
    with SessionLocal() as db:
        emit_log(
            db,
            event_type="SERVER_STARTED",
            message="CloudGuard Zero Trust API started with observability middleware enabled.",
            category="server",
            level="Info",
        )
        capture_snapshot(db=db)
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

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def observability_middleware(request: Request, call_next):
    path = request.url.path
    if path in {"/metrics", "/favicon.ico"}:
        return await call_next(request)

    method = request.method
    client_ip = request.client.host if request.client else None
    t0 = time.perf_counter()
    request_started()

    try:
        response = await call_next(request)
    except Exception as exc:
        elapsed = time.perf_counter() - t0
        record_http_request(method, path, 500, elapsed)
        with SessionLocal() as db:
            emit_log(
                db,
                event_type="UNHANDLED_EXCEPTION",
                message=f"Unhandled error on {method} {path}: {exc}",
                category="api_error",
                level="Critical",
                method=method,
                path=path,
                status_code=500,
                latency_ms=round(elapsed * 1000.0, 2),
                client_ip=client_ip,
            )
        raise

    elapsed = time.perf_counter() - t0
    status_code = response.status_code
    record_http_request(method, path, status_code, elapsed)

    if status_code >= 400:
        with SessionLocal() as db:
            emit_log(
                db,
                event_type="HTTP_ERROR" if status_code >= 500 else "REQUEST_FAILED",
                message=f"{method} {path} returned HTTP {status_code} in {round(elapsed * 1000.0, 2)}ms.",
                category="api_error" if status_code >= 500 else "failed_request",
                level="High" if status_code >= 500 else "Warning",
                method=method,
                path=path,
                status_code=status_code,
                latency_ms=round(elapsed * 1000.0, 2),
                client_ip=client_ip,
            )
    return response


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
