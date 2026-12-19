"""Titik masuk FastAPI. Jalankan: uvicorn logguard.api.main:app --reload"""

from fastapi import FastAPI

from logguard.api.routes import alerts, auth, stats, uploads
from logguard.config import Settings, get_settings
from logguard.storage.db import init_db, make_engine


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    app = FastAPI(title=settings.app_name, version=settings.version)

    engine = make_engine(settings.database_url)
    init_db(engine)
    app.state.settings = settings
    app.state.engine = engine

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": settings.version}

    for router in (auth.router, uploads.router, alerts.router, stats.router):
        app.include_router(router, prefix="/api/v1")
    return app


app = create_app()
