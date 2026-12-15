"""Endpoint autentikasi: login dan info pengguna saat ini."""

from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select

from logguard.api.deps import CurrentUser, SessionDep, SettingsDep
from logguard.api.security import DUMMY_HASH, create_access_token, verify_password
from logguard.storage.models import User

router = APIRouter(prefix="/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    id: int
    username: str
    role: str


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, session: SessionDep, settings: SettingsDep) -> TokenResponse:
    user = session.scalars(select(User).where(User.username == body.username)).first()
    # Selalu verifikasi hash (palsu bila user tidak ada) agar waktu respons tidak membocorkan
    # apakah username ada, dan beri pesan error yang sama untuk kedua kasus.
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not valid:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login gagal")
    return TokenResponse(access_token=create_access_token(user.id, user.role, settings))


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> UserOut:
    return UserOut(id=user.id, username=user.username, role=user.role)
