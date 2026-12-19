from datetime import UTC, datetime

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from logguard.storage.db import init_db, make_engine, session_scope
from logguard.storage.models import Alert, Feedback, Upload, User


@pytest.fixture
def engine():
    engine = make_engine("sqlite://")
    init_db(engine)
    return engine


def _user(session, name="admin"):
    user = User(username=name, password_hash="x", role="admin")
    session.add(user)
    session.flush()
    return user


def _alert(session, upload_id):
    alert = Alert(
        upload_id=upload_id,
        timestamp=datetime(2026, 11, 1, 10, 0, tzinfo=UTC),
        ip="203.0.113.5",
        method="GET",
        url="/index.php?id=1' OR 1=1--",
        kind="sqli",
        reason="sql_hits > 0",
    )
    session.add(alert)
    session.flush()
    return alert


def test_defaults_and_relationships(engine):
    with session_scope(engine) as session:
        user = _user(session)
        upload = Upload(filename="a.log", uploaded_by=user.id)
        session.add(upload)
        session.flush()
        alert = _alert(session, upload.id)
        session.add(Feedback(alert_id=alert.id, user_id=user.id, verdict="false_positive"))

    with session_scope(engine) as session:
        alert = session.scalars(select(Alert)).one()
        assert alert.status == "open"
        assert alert.detector == "rule"
        assert alert.upload.filename == "a.log"
        assert [f.verdict for f in alert.feedback] == ["false_positive"]
        assert alert.created_at is not None


def test_username_must_be_unique(engine):
    with pytest.raises(IntegrityError):
        with session_scope(engine) as session:
            _user(session, "ana")
            _user(session, "ana")


def test_foreign_key_is_enforced(engine):
    with pytest.raises(IntegrityError):
        with session_scope(engine) as session:
            _alert(session, upload_id=999)


def test_rollback_on_error(engine):
    with pytest.raises(RuntimeError):
        with session_scope(engine) as session:
            _user(session, "sementara")
            raise RuntimeError("gagal")
    with session_scope(engine) as session:
        assert session.scalars(select(User)).all() == []
