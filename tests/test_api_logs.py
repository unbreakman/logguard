import pytest
from fastapi.testclient import TestClient

from logguard.api.main import create_app
from logguard.api.security import hash_password
from logguard.config import Settings
from logguard.storage.db import session_scope
from logguard.storage.models import User


def _line(ip, second, url, method="GET"):
    return (
        f'{ip} - - [01/Nov/2026:10:00:{second:02d} +0000] "{method} {url} HTTP/1.1" '
        f'200 512 "-" "Mozilla/5.0"'
    )


LOG = "\n".join(
    [
        _line("10.0.0.1", 1, "/index.php"),
        _line("10.0.0.9", 2, "/item.php?id=1%27%20OR%201=1--"),
        _line("10.0.0.9", 3, "/config.php.bak"),
        "baris rusak",
    ]
)


@pytest.fixture
def client():
    app = create_app(Settings(database_url="sqlite://", jwt_secret="x" * 40, max_upload_mb=1))
    with session_scope(app.state.engine) as session:
        session.add(User(username="ana", password_hash=hash_password("sandi-ana-1"), role="admin"))
        session.add(
            User(username="budi", password_hash=hash_password("sandi-budi-1"), role="viewer")
        )
    return TestClient(app)


def _headers(client, username, password):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


@pytest.fixture
def admin(client):
    return _headers(client, "ana", "sandi-ana-1")


@pytest.fixture
def viewer(client):
    return _headers(client, "budi", "sandi-budi-1")


def _upload(client, headers, content=LOG, name="access.log"):
    return client.post(
        "/api/v1/uploads", headers=headers, files={"file": (name, content, "text/plain")}
    )


def test_upload_requires_admin(client, viewer):
    files = {"file": ("a.log", LOG, "text/plain")}
    assert client.post("/api/v1/uploads", files=files).status_code == 401
    assert _upload(client, viewer).status_code == 403


def test_upload_analyzes_and_stores_alerts(client, admin):
    response = _upload(client, admin)
    assert response.status_code == 201
    body = response.json()
    assert (body["n_lines"], body["n_skipped"], body["n_alerts"]) == (3, 1, 2)
    assert body["filename"] == "access.log"
    page = client.get("/api/v1/alerts", headers=admin).json()
    assert page["total"] == 2
    assert {a["kind"] for a in page["items"]} == {"sqli", "scan"}


def test_upload_rejects_unrecognized_and_oversized_files(client, admin):
    assert _upload(client, admin, content="bukan log sama sekali").status_code == 400
    assert _upload(client, admin, content="").status_code == 400
    too_big = "x" * (1024 * 1024 + 1)
    assert _upload(client, admin, content=too_big).status_code == 413


def test_filename_is_reduced_to_base_name(client, admin):
    body = _upload(client, admin, name="C:\\data\\..\\rahasia\\access.log").json()
    assert body["filename"] == "access.log"


def test_viewer_can_read_but_lists_require_token(client, admin, viewer):
    _upload(client, admin)
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.get("/api/v1/uploads").status_code == 401
    assert len(client.get("/api/v1/uploads", headers=viewer).json()) == 1
    assert client.get("/api/v1/alerts", headers=viewer).status_code == 200


def test_alert_filters_and_pagination(client, admin):
    _upload(client, admin)
    only_sqli = client.get("/api/v1/alerts?kind=sqli", headers=admin).json()
    assert only_sqli["total"] == 1
    assert only_sqli["items"][0]["ip"] == "10.0.0.9"
    assert client.get("/api/v1/alerts?ip=10.0.0.1", headers=admin).json()["total"] == 0
    assert client.get("/api/v1/alerts?status=confirmed", headers=admin).json()["total"] == 0
    page = client.get("/api/v1/alerts?limit=1&offset=1", headers=admin).json()
    assert page["total"] == 2
    assert len(page["items"]) == 1


def test_alert_filter_validation(client, admin):
    assert client.get("/api/v1/alerts?kind=ngawur", headers=admin).status_code == 422
    assert client.get("/api/v1/alerts?limit=0", headers=admin).status_code == 422
    assert client.get("/api/v1/alerts?limit=1000", headers=admin).status_code == 422
    assert client.get("/api/v1/alerts?offset=-1", headers=admin).status_code == 422


def test_alert_detail_and_not_found(client, admin):
    _upload(client, admin)
    first = client.get("/api/v1/alerts", headers=admin).json()["items"][0]
    detail = client.get(f"/api/v1/alerts/{first['id']}", headers=admin).json()
    assert detail["reason"]
    assert detail["feedback"] == []
    assert client.get("/api/v1/alerts/9999", headers=admin).status_code == 404


def _first_alert_id(client, admin):
    return client.get("/api/v1/alerts", headers=admin).json()["items"][0]["id"]


def test_feedback_updates_status_and_keeps_history(client, admin):
    _upload(client, admin)
    alert_id = _first_alert_id(client, admin)
    url = f"/api/v1/alerts/{alert_id}/feedback"
    first = client.post(url, headers=admin, json={"verdict": "false_positive", "note": "uji"})
    assert first.status_code == 201
    assert first.json()["status"] == "false_positive"
    second = client.post(url, headers=admin, json={"verdict": "confirmed"})
    body = second.json()
    assert body["status"] == "confirmed"
    assert [f["verdict"] for f in body["feedback"]] == ["false_positive", "confirmed"]
    assert body["feedback"][0]["note"] == "uji"
    only = client.get("/api/v1/alerts?status=confirmed", headers=admin).json()
    assert only["total"] == 1


def test_feedback_rules(client, admin, viewer):
    _upload(client, admin)
    alert_id = _first_alert_id(client, admin)
    url = f"/api/v1/alerts/{alert_id}/feedback"
    payload = {"verdict": "confirmed"}
    assert client.post(url, json=payload).status_code == 401
    assert client.post(url, headers=viewer, json=payload).status_code == 403
    assert client.post(url, headers=admin, json={"verdict": "ngawur"}).status_code == 422
    assert client.post(url, headers=admin, json={}).status_code == 422
    missing = client.post("/api/v1/alerts/9999/feedback", headers=admin, json=payload)
    assert missing.status_code == 404


def test_stats_empty_and_filled(client, admin, viewer):
    empty = client.get("/api/v1/stats", headers=viewer).json()
    assert empty["total_alerts"] == 0
    assert empty["by_kind"]["sqli"] == 0
    assert empty["top_ips"] == []
    assert client.get("/api/v1/stats").status_code == 401

    _upload(client, admin)
    stats = client.get("/api/v1/stats", headers=viewer).json()
    assert stats["n_uploads"] == 1
    assert stats["total_alerts"] == 2
    assert stats["by_kind"]["sqli"] == 1
    assert stats["by_kind"]["scan"] == 1
    assert stats["by_status"] == {"open": 2, "false_positive": 0, "confirmed": 0}
    assert stats["top_ips"] == [{"ip": "10.0.0.9", "alerts": 2}]
