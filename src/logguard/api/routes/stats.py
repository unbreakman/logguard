"""Endpoint ringkasan statistik untuk dashboard."""

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import func, select

from logguard.api.deps import CurrentUser, SessionDep
from logguard.storage.models import ALERT_KINDS, ALERT_STATUSES, Alert, Upload

router = APIRouter(prefix="/stats", tags=["stats"])

TOP_IPS = 10


class IpCount(BaseModel):
    ip: str
    alerts: int


class StatsOut(BaseModel):
    n_uploads: int
    total_alerts: int
    by_kind: dict[str, int]
    by_status: dict[str, int]
    top_ips: list[IpCount]


@router.get("", response_model=StatsOut)
def get_stats(_user: CurrentUser, session: SessionDep) -> StatsOut:
    by_kind = dict.fromkeys(ALERT_KINDS, 0)
    by_kind.update(session.execute(select(Alert.kind, func.count()).group_by(Alert.kind)).all())
    by_status = dict.fromkeys(ALERT_STATUSES, 0)
    by_status.update(
        session.execute(select(Alert.status, func.count()).group_by(Alert.status)).all()
    )
    top = session.execute(
        select(Alert.ip, func.count().label("n"))
        .group_by(Alert.ip)
        .order_by(func.count().desc(), Alert.ip)
        .limit(TOP_IPS)
    ).all()
    return StatsOut(
        n_uploads=session.scalar(select(func.count()).select_from(Upload)) or 0,
        total_alerts=sum(by_kind.values()),
        by_kind=by_kind,
        by_status=by_status,
        top_ips=[IpCount(ip=ip, alerts=n) for ip, n in top],
    )
