"""FastAPI application factory and Uvicorn entry point for RDRS."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api.routes import router as api_router
from app.core.config import RDRSConfig, load_config
from app.core.logging_config import configure_logging, shutdown_logging
from app.service import RDRSService


def create_app(
    config: RDRSConfig | None = None,
    *,
    start_monitors: bool = True,
    base_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the RDRS FastAPI application."""
    cfg = config or load_config("config.yaml")
    resolved_base = base_dir or Path.cwd()

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI):
        configure_logging(cfg.logging)
        service = RDRSService(cfg, base_dir=resolved_base)
        app_instance.state.rdrs_service = service
        if start_monitors:
            service.start()
        try:
            yield
        finally:
            service.stop()
            shutdown_logging()

    app = FastAPI(
        title=f"{cfg.app.name} API",
        version=cfg.app.version,
        description=(
            "Defensive Ransomware Detection and Response System REST API "
            "(Simulation Mode)"
        ),
        lifespan=lifespan,
    )
    app.include_router(api_router)

    static_dir = Path(__file__).resolve().parent.parent / "dashboard" / "static"
    templates_dir = Path(__file__).resolve().parent.parent / "dashboard" / "templates"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    if templates_dir.exists():
        app.state.templates = Jinja2Templates(directory=str(templates_dir))

    return app


app = create_app()
