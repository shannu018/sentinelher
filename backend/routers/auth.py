"""Authentication & operator RSA public-key endpoints."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, status

from backend.db import db, new_id, utc_now_iso
from backend.schemas import AuthResponse, LoginRequest, RegisterRequest, UserPublic
from backend.security import (
    create_access_token,
    decode_access_token,
    envelope_crypto,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def get_optional_user(authorization: Optional[str] = Header(default=None)) -> Optional[dict[str, Any]]:
    if not authorization or not authorization.lower().startswith("bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    payload = decode_access_token(token)
    if not payload:
        return None
    with db.connect() as conn:
        row = conn.execute("SELECT id, email, full_name, role, phone, created_at FROM users WHERE id = ?", (payload["sub"],)).fetchone()
    return dict(row) if row else None


def require_user(user: Optional[dict[str, Any]] = Depends(get_optional_user)) -> dict[str, Any]:
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    return user


def require_operator(user: dict[str, Any] = Depends(require_user)) -> dict[str, Any]:
    if user.get("role") != "operator":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Operator privileges required.")
    return user


@router.post("/register", response_model=AuthResponse, status_code=201)
def register(body: RegisterRequest) -> AuthResponse:
    email = body.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Valid email address required.")
    with db.connect() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with this email already exists.")
        user_id = new_id("user")
        now = utc_now_iso()
        conn.execute(
            """INSERT INTO users (id, email, full_name, password_hash, role, phone, created_at)
               VALUES (?, ?, ?, ?, 'citizen', ?, ?)""",
            (user_id, email, body.full_name.strip(), hash_password(body.password), body.phone.strip(), now),
        )
    token, ttl = create_access_token(user_id, email, "citizen")
    db.log_audit("USER_REGISTER", "user", user_id, user_id, email)
    return AuthResponse(
        access_token=token,
        expires_in_seconds=ttl,
        user=UserPublic(id=user_id, email=email, full_name=body.full_name.strip(), role="citizen", phone=body.phone.strip(), created_at=now),
    )


@router.post("/login", response_model=AuthResponse)
def login(body: LoginRequest) -> AuthResponse:
    email = body.email.strip().lower()
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not verify_password(body.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    token, ttl = create_access_token(row["id"], row["email"], row["role"])
    db.log_audit("USER_LOGIN", "user", row["id"], row["id"], row["email"])
    return AuthResponse(
        access_token=token,
        expires_in_seconds=ttl,
        user=UserPublic(
            id=row["id"],
            email=row["email"],
            full_name=row["full_name"],
            role=row["role"],
            phone=row["phone"] or "",
            created_at=row["created_at"],
        ),
    )


@router.get("/me", response_model=UserPublic)
def me(user: dict[str, Any] = Depends(require_user)) -> UserPublic:
    return UserPublic(**user)


@router.get("/operator-public-key")
def operator_public_key() -> dict[str, str]:
    """Public RSA-2048 key so clients can verify or wrap DEKs to the triage operator."""
    return {
        "key_id": envelope_crypto.key_id,
        "algorithm": "RSA-OAEP-SHA256",
        "public_key_pem": envelope_crypto.public_key_pem(),
    }
