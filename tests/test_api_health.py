from fastapi.testclient import TestClient

from logguard.api.main import create_app
from logguard.config import Settings


def _client():
    return TestClient(create_app(Settings(database_url="sqlite://")))


def test_health_ok():
    response = _client().get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_unknown_path_is_404():
    assert _client().get("/api/v1/tidak-ada").status_code == 404
