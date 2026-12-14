"""Titik masuk FastAPI. Jalankan: uvicorn logguard.api.main:app --reload"""

from fastapi import FastAPI

from logguard.config import get_settings


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title=settings.app_name, version=settings.version)

    @app.get("/api/v1/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": settings.version}

    return app


app = create_app()
