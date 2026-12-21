"""
FileGuard AI — FastAPI application entry point.

Run (from the backend/ folder):
    ..\\.venv\\Scripts\\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
Swagger docs: http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import logging
import threading
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse

from .config import get_settings
from .core.storage import cleanup_expired
from .database import SessionLocal, init_db

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("fileguard")
settings = get_settings()
_stop = threading.Event()


def _cleanup_loop() -> None:
    """Periodically delete expired temp uploads / sanitized copies."""
    from .models import Scan

    while not _stop.wait(300):
        try:
            removed = cleanup_expired()
            # Forget temp references whose files are gone.
            with SessionLocal() as db:
                for s in db.query(Scan).filter(Scan.temp_file.isnot(None)).all():
                    if not (settings.temp_dir / s.temp_file).exists():
                        s.temp_file = None
                db.commit()
            if removed:
                log.info("Cleanup removed %d expired temporary file(s)", removed)
        except Exception:  # noqa: BLE001
            log.exception("Cleanup failed")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    cleanup_expired()
    t = threading.Thread(target=_cleanup_loop, daemon=True, name="cleanup")
    t.start()
    yield
    _stop.set()


app = FastAPI(
    title="FileGuard AI API",
    version=settings.version,
    description="Intelligent multi-format threat detection and file sanitization using explainable ML. "
                "All analysis is static: uploaded files are never executed.",
    lifespan=lifespan,
)

app.add_middleware(TrustedHostMiddleware, allowed_hosts=get_settings().allowed_hosts)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError):
    return JSONResponse(status_code=422, content={"detail": "Invalid request", "errors": exc.errors()})


@app.exception_handler(Exception)
async def unhandled_handler(_: Request, exc: Exception):
    log.exception("Unhandled error")
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


from .api import features, reports, sanitize, scans, system  # noqa: E402

app.include_router(system.router)
app.include_router(scans.router)
app.include_router(reports.router)
app.include_router(features.router)
app.include_router(sanitize.router)
