from fastapi.testclient import TestClient

from logguard.api.main import create_app


def test_health_ok():
    client = TestClient(create_app())
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_unknown_path_is_404():
    client = TestClient(create_app())
    assert client.get("/api/v1/tidak-ada").status_code == 404
