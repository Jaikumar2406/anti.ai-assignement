"""DWIO FastAPI application entry point."""

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import (
    alerts,
    allowlist,
    blocks,
    collect,
    export,
    health,
    honeypot,
    iocs,
    sources,
    system,
)
from .api.deps import require_api_key
from .config import settings
from .logging_config import configure_logging
from .scheduler import shutdown_scheduler, start_scheduler

VERSION = "0.1.0"
API_PREFIX = "/api/v1"


@asynccontextmanager
async def lifespan(_: FastAPI):
    configure_logging()
    if settings.scheduler_enabled and settings.app_env != "test":
        start_scheduler()
    yield
    shutdown_scheduler()


app = FastAPI(
    title="DWIO — Dark Web Intelligence Orchestrator",
    version=VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health.router)
app.include_router(health.router, prefix=API_PREFIX)

protected = [Depends(require_api_key)]
app.include_router(sources.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(collect.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(iocs.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(honeypot.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(alerts.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(blocks.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(allowlist.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(system.router, prefix=API_PREFIX, dependencies=protected)
app.include_router(export.router, prefix=API_PREFIX, dependencies=protected)


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    if isinstance(exc.detail, dict) and "error" in exc.detail:
        return JSONResponse(status_code=exc.status_code, content=exc.detail)
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": "HTTP_ERROR", "message": str(exc.detail)}},
    )
