"""Modular Monolith DLP Server Entrypoint (FastAPI + Uvicorn)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from backend.config import settings
from backend.database import Base, SessionLocal, engine
from backend.routers import agents, auth, dashboard, incidents, policies, rules, sandbox
from backend.seed import seed_database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dlp.server")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    logger.info("Initializing database schema & domestic compliance seed data...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    logger.info("DLP Modular Monolith Server ready.")
    yield


app = FastAPI(
    title=settings.APP_TITLE,
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register domain routers
app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(rules.router)
app.include_router(policies.router)
app.include_router(agents.router)
app.include_router(incidents.router)
app.include_router(sandbox.router)


@app.get("/api/v1/health", tags=["系统状态"])
def healthcheck():
    return {
        "status": "ok",
        "title": settings.APP_TITLE,
        "version": settings.APP_VERSION,
        "architecture": "modular-monolith",
    }


# Serve built React SPA directly from the monolith when frontend/dist exists
_dist: Path = settings.FRONTEND_DIST_DIR
if _dist.exists() and (_dist / "index.html").exists():
    assets_dir = _dist / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/"):
            return {"detail": "Not Found"}
        target = _dist / full_path
        if target.is_file():
            return FileResponse(str(target))
        return FileResponse(str(_dist / "index.html"))
