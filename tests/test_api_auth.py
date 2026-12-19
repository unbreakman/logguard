import pytest
from fastapi.testclient import TestClient

from logguard.api.main import create_app
from logguard.api.security import hash_password
from logguard.config import Settings
from logguard.storage.db import session_scope
from logguard.storage.models import User


@pytest.fixture
def client():
    app = create_app(Settings(database_url="sqlite://", jwt_secret="x" * 40))
    with session_scope(app.state.engine) as session:
        session.add(User(username="ana", password_hash=hash_password("sandi-ana-1"), role="admin"))
        session.add(
            User(username="budi", password_hash=hash_password("sandi-budi-1"), role="viewer")
        )
    return TestClient(app)


def _login(client, username, password):
    return client.post("/api/v1/auth/login", json={"username": username, "password": password})


def _auth(client, username, password):
    token = _login(client, username, password).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_login_success_and_me(client):
    response = _login(client, "ana", "sandi-ana-1")
    assert response.status_code == 200
    assert response.json()["token_type"] == "bearer"
    me = client.get("/api/v1/auth/me", headers=_auth(client, "ana", "sandi-ana-1"))
    assert me.status_code == 200
    assert me.json() == {"id": 1, "username": "ana", "role": "admin"}
    assert "password" not in me.text


def test_wrong_password_and_unknown_user_give_same_error(client):
    wrong = _login(client, "ana", "salah")
    unknown = _login(client, "tidak-ada", "sandi-ana-1")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_me_requires_valid_token(client):
    assert client.get("/api/v1/auth/me").status_code == 401
    bad = {"Authorization": "Bearer token-ngawur"}
    assert client.get("/api/v1/auth/me", headers=bad).status_code == 401


def test_login_validates_input(client):
    assert client.post("/api/v1/auth/login", json={"username": "ana"}).status_code == 422


def test_token_of_deleted_user_stops_working(client):
    headers = _auth(client, "budi", "sandi-budi-1")
    with session_scope(client.app.state.engine) as session:
        session.delete(session.query(User).filter_by(username="budi").one())
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
