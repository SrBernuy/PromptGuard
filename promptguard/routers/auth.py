"""Username/password sessions for the web interface (requirement 10.3)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Request, Response, status

from .. import store
from ..schemas import LoginRequest, PasswordChange, Session, UserPublic
from ..security import (
    Authenticated,
    Identity,
    authenticate,
    bearer_token,
    create_session,
    hash_password,
    revoke_session,
    revoke_sessions_for,
    session_expires_at,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["authentication"])


def _session(identity: Identity, token: str, expires_at: datetime) -> Session:
    with store.lock:
        visibility = store.visibility
    return Session(
        token=token, expires_at=expires_at, user=identity.public(), visibility=visibility
    )


@router.post("/login", response_model=Session)
def login(credentials: LoginRequest) -> Session:
    """Exchange credentials for a short-lived bearer token."""
    identity = authenticate(credentials.username, credentials.password)
    if identity is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect username or password"
        )
    token, expires_at = create_session(identity.username, identity.role)
    return _session(identity, token, expires_at)


@router.get("/me", response_model=Session)
def whoami(identity: Authenticated, request: Request) -> Session:
    """Re-validate a stored token so the SPA can restore a session on reload."""
    token = bearer_token(request) or ""
    expires_at = session_expires_at(token) or datetime.now(timezone.utc) + timedelta(hours=12)
    return _session(identity, token, expires_at)


@router.post("/logout", status_code=204)
def logout(identity: Authenticated, request: Request) -> Response:
    token = bearer_token(request)
    if token:
        revoke_session(token)
    return Response(status_code=204)


@router.post("/password", response_model=UserPublic, tags=["administration"])
def change_password(change: PasswordChange, identity: Authenticated) -> UserPublic:
    """Change your own password; every existing session is invalidated."""
    with store.lock:
        account = store.users.get(identity.username)
    if account is None or not verify_password(change.current_password, account["password_hash"]):
        raise HTTPException(status_code=400, detail="The current password is not correct")
    with store.lock:
        store.users[identity.username]["password_hash"] = hash_password(change.new_password)
        store.save_users()
    revoke_sessions_for(identity.username)
    return identity.public()
