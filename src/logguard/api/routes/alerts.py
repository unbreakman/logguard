"""Endpoint alert: daftar (dengan filter dan halaman), detail, dan umpan balik."""

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from logguard.api.deps import AdminUser, CurrentUser, SessionDep
from logguard.storage.models import Alert, Feedback

router = APIRouter(prefix="/alerts", tags=["alerts"])

Kind = Literal["sqli", "xss", "traversal", "scan", "crlf", "bruteforce"]
Status = Literal["open", "false_positive", "confirmed"]


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    upload_id: int
    timestamp: datetime
    ip: str
    method: str
    url: str
    kind: str
    detector: str
    reason: str
    status: str


class FeedbackOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    verdict: str
    note: str | None
    created_at: datetime


class AlertDetail(AlertOut):
    feedback: list[FeedbackOut]


class FeedbackIn(BaseModel):
    verdict: Literal["false_positive", "confirmed"]
    note: str | None = Field(default=None, max_length=1000)


class AlertPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[AlertOut]


@router.get("", response_model=AlertPage)
def list_alerts(
    _user: CurrentUser,
    session: SessionDep,
    kind: Kind | None = None,
    status: Status | None = None,
    ip: Annotated[str | None, Query(max_length=64)] = None,
    upload_id: int | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertPage:
    conditions = []
    if kind is not None:
        conditions.append(Alert.kind == kind)
    if status is not None:
        conditions.append(Alert.status == status)
    if ip is not None:
        conditions.append(Alert.ip == ip)
    if upload_id is not None:
        conditions.append(Alert.upload_id == upload_id)

    total = session.scalar(select(func.count()).select_from(Alert).where(*conditions)) or 0
    items = session.scalars(
        select(Alert)
        .where(*conditions)
        .order_by(Alert.timestamp.desc(), Alert.id.desc())
        .limit(limit)
        .offset(offset)
    ).all()
    return AlertPage(total=total, limit=limit, offset=offset, items=list(items))


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int, _user: CurrentUser, session: SessionDep) -> Alert:
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert tidak ditemukan")
    return alert


@router.post("/{alert_id}/feedback", response_model=AlertDetail, status_code=201)
def add_feedback(alert_id: int, body: FeedbackIn, user: AdminUser, session: SessionDep) -> Alert:
    """Tandai alert sebagai false positive atau terkonfirmasi. Riwayat disimpan semua."""
    alert = session.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert tidak ditemukan")
    session.add(Feedback(alert_id=alert.id, user_id=user.id, verdict=body.verdict, note=body.note))
    alert.status = body.verdict
    session.flush()
    session.refresh(alert)
    return alert
