"""Authentication for the testbed.

Handles AUTHENTICATION only (who are you) and never AUTHORIZATION
(are you allowed). Keeping them separate is what lets Module 1 hold
authorization flaws while login itself stays correct.
"""

import secrets

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from testbed.models import PublicUser, User
from testbed.store import get_user_by_id, get_user_by_username

# Issued token -> user id. In-memory, so all tokens die on server restart.
TOKENS: dict[str, int] = {}

bearer_scheme = HTTPBearer(auto_error=False)
router = APIRouter(tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: PublicUser


@router.post("/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest) -> LoginResponse:
    """Exchange credentials for a bearer token."""
    user = get_user_by_username(payload.username)
    if user is None or user.password != payload.password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    token = secrets.token_urlsafe(24)
    TOKENS[token] = user.id

    return LoginResponse(
        access_token=token,
        user=PublicUser(
            id=user.id,
            username=user.username,
            role=user.role,
            full_name=user.full_name,
        ),
    )


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> User:
    """Resolve the caller's identity from the Authorization header.

    Returns WHO the caller is. Makes no decision about WHAT they may do.
    """
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or malformed Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = TOKENS.get(credentials.credentials)
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )

    user = get_user_by_id(user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token refers to an unknown user",
        )

    return user


@router.get("/auth/me", response_model=PublicUser)
def whoami(current_user: User = Depends(get_current_user)) -> PublicUser:
    """Echo the caller's own identity. Used by the scanner to confirm each token works."""
    return PublicUser(
        id=current_user.id,
        username=current_user.username,
        role=current_user.role,
        full_name=current_user.full_name,
    )