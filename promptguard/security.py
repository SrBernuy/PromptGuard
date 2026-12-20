"""Authentication for both access paths.

Two credentials coexist on purpose:

* ``X-API-Key``: the flat administration key used by scripts and by the
  existing integration tests.
* ``Authorization: Bearer <token>``: short-lived session tokens issued to the
  web interface after a username/password login (requirement 10.3).

Passwords are salted and stretched with PBKDF2-HMAC-SHA256.  This is a local,
on-premise demo service, so sessions live in memory and disappear on restart.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from threading import RLock
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from . import config, store
from .schemas import Role, UserPublic

_PBKDF2_ROUNDS = 120_000
_lock = RLock()
_sessions: dict[str, dict] = {}


# Passwords
def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${_PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


# Sessions
@dataclass(frozen=True)
class Identity:
    username: str
    role: Role
    via: str  # "session" or "api-key"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    def public(self) -> UserPublic:
        return UserPublic(username=self.username, role=self.role)


def _purge_expired(now: datetime) -> None:
    for token, session in tuple(_sessions.items()):
        if session["expires_at"] <= now:
            del _sessions[token]


def create_session(username: str, role: Role) -> tuple[str, datetime]:
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)
    expires_at = now + timedelta(seconds=config.SESSION_TTL_SECONDS)
    with _lock:
        _purge_expired(now)
        _sessions[token] = {"username": username, "role": role, "expires_at": expires_at}
    return token, expires_at


def revoke_session(token: str) -> None:
    with _lock:
        _sessions.pop(token, None)


def revoke_sessions_for(username: str) -> None:
    with _lock:
        for token, session in tuple(_sessions.items()):
            if session["username"] == username:
                del _sessions[token]


def _session_identity(token: str) -> Identity | None:
    now = datetime.now(timezone.utc)
    with _lock:
        _purge_expired(now)
        session = _sessions.get(token)
    if session is None:
        return None
    return Identity(username=session["username"], role=session["role"], via="session")


def authenticate(username: str, password: str) -> Identity | None:
    with store.lock:
        account = store.users.get(username)
    if account is None or not verify_password(password, account["password_hash"]):
        return None
    role: Role = "admin" if account["role"] == "admin" else "user"
    return Identity(username=username, role=role, via="session")


# FastAPI dependencies
def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    return token.strip() if scheme.lower() == "bearer" and token.strip() else None


def optional_identity(request: Request) -> Identity | None:
    """Best-effort identity: a session, the admin key, or nothing at all."""
    token = _bearer_token(request)
    if token:
        identity = _session_identity(token)
        if identity is not None:
            return identity
    key = request.headers.get("X-API-Key")
    expected = config.admin_api_key()
    if key and expected and hmac.compare_digest(key, expected):
        return Identity(username="api-key", role="admin", via="api-key")
    return None


CurrentIdentity = Annotated[Identity | None, Depends(optional_identity)]


def require_identity(identity: CurrentIdentity) -> Identity:
    if identity is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return identity


def require_admin(request: Request) -> Identity:
    """Allow an admin session token or the configured ``X-API-Key``."""
    token = _bearer_token(request)
    if token:
        identity = _session_identity(token)
        if identity is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Session expired or invalid",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not identity.is_admin:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator role required",
            )
        return identity

    expected = config.admin_api_key()
    if not expected:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Administration is disabled until PROMPT_GUARD_API_KEY is configured",
        )
    key = request.headers.get("X-API-Key")
    if key is None or not hmac.compare_digest(key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return Identity(username="api-key", role="admin", via="api-key")


Admin = Annotated[Identity, Depends(require_admin)]
Authenticated = Annotated[Identity, Depends(require_identity)]


def session_expires_at(token: str) -> datetime | None:
    """Expiry of *token*, or ``None`` when it is unknown or already expired."""
    now = datetime.now(timezone.utc)
    with _lock:
        _purge_expired(now)
        session = _sessions.get(token)
    return session["expires_at"] if session else None


def bearer_token(request: Request) -> str | None:
    """Public accessor for the ``Authorization: Bearer`` value, if any."""
    return _bearer_token(request)
