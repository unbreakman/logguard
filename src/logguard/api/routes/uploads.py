"""Endpoint unggah log: analisis file log lalu simpan alert-nya."""

from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath
from typing import Annotated

from fastapi import APIRouter, File, HTTPException, UploadFile, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

from logguard.api.deps import AdminUser, CurrentUser, SessionDep, SettingsDep
from logguard.detectors.pipeline import analyze_log_text
from logguard.storage.models import Alert, Upload

router = APIRouter(prefix="/uploads", tags=["uploads"])


class UploadOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    uploaded_by: int
    n_lines: int
    n_skipped: int
    n_alerts: int
    created_at: datetime


def _safe_filename(name: str | None) -> str:
    """Ambil nama file saja (tanpa folder) dan batasi panjangnya."""
    base = PurePosixPath(PureWindowsPath(name or "").name).name
    return (base or "log")[:255]


@router.post("", response_model=UploadOut, status_code=status.HTTP_201_CREATED)
def upload_log(
    file: Annotated[UploadFile, File()],
    user: AdminUser,
    session: SessionDep,
    settings: SettingsDep,
) -> Upload:
    limit = settings.max_upload_mb * 1024 * 1024
    data = file.file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(
            status_code=413,
            detail=f"File terlalu besar (maksimal {settings.max_upload_mb} MB)",
        )

    result = analyze_log_text(data.decode("utf-8", errors="replace"))
    if result.n_lines == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Tidak ada baris log Nginx (format combined) yang dikenali",
        )

    upload = Upload(
        filename=_safe_filename(file.filename),
        uploaded_by=user.id,
        n_lines=result.n_lines,
        n_skipped=result.n_skipped,
        n_alerts=len(result.alerts),
    )
    session.add(upload)
    session.flush()
    session.add_all(
        Alert(
            upload_id=upload.id,
            timestamp=draft.timestamp,
            ip=draft.ip,
            method=draft.method,
            url=draft.url,
            kind=draft.kind,
            detector=draft.detector,
            reason=draft.reason,
        )
        for draft in result.alerts
    )
    session.flush()
    session.refresh(upload)
    return upload


@router.get("", response_model=list[UploadOut])
def list_uploads(_user: CurrentUser, session: SessionDep) -> list[Upload]:
    return list(session.scalars(select(Upload).order_by(Upload.id.desc())))
