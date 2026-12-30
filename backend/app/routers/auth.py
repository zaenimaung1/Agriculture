from datetime import datetime, timezone
import secrets
from typing import Literal
from urllib.parse import urlencode, urlsplit

from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from bson import ObjectId
from fastapi import APIRouter, HTTPException, Request, status
from httpx import HTTPError
from joserfc.errors import JoseError
from pymongo import ASCENDING
from pymongo.collation import Collation
from pymongo.errors import DuplicateKeyError
from starlette.responses import RedirectResponse

from app.core.config import settings
from app.core.roles import Role
from app.core.security import create_access_token, hash_password, verify_password
from app.db.mongodb import get_db
from app.models.user import LoginRequest, TokenResponse, UserCreate, UserPublic


router = APIRouter()
oauth = OAuth()
EMAIL_COLLATION = Collation(locale="en", strength=2)


def _register_oidc_client():
    return oauth.register(
        name="oidc",
        client_id=settings.oidc_client_id,
        client_secret=settings.oidc_client_secret,
        server_metadata_url=f"{settings.oidc_issuer_url.rstrip('/')}/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
        code_challenge_method="S256",
    )


def _safe_return_to(value: str | None) -> str | None:
    if (
        not value
        or not value.startswith("/")
        or value.startswith("//")
        or "\\" in value
        or any(ord(char) < 32 for char in value)
    ):
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme or parsed.netloc:
        return None
    return value


def _verified_email(userinfo: dict) -> str | None:
    email = userinfo.get("email")
    if not isinstance(email, str) or not email.strip() or userinfo.get("email_verified") is not True:
        return None
    return email.strip().lower()


def _frontend_login_url() -> str:
    frontend = settings.oidc_frontend_url.strip().rstrip("/")
    if not frontend:
        origins = settings.allowed_origins_list()
        frontend = origins[0].rstrip("/") if origins else ""
    if not frontend:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="SSO frontend URL is not configured")
    return f"{frontend}/login"


def _sso_error_redirect(request: Request, error: str) -> RedirectResponse:
    request.session.clear()
    return RedirectResponse(
        f"{_frontend_login_url()}?{urlencode({'sso_error': error})}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


def _oidc_client():
    if not settings.oidc_enabled:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="SSO is not configured")
    client = oauth.create_client("oidc")
    if client is None:
        client = _register_oidc_client()
    return client


def _resolve_role(email: str) -> Role:
    if settings.admin_email and email.lower() == settings.admin_email.lower():
        return Role.ADMIN
    return Role.USER


async def ensure_user_email_index():
    await get_db()["users"].create_index(
        [("email", ASCENDING)],
        unique=True,
        collation=EMAIL_COLLATION,
        name="email_unique_ci",
    )


async def ensure_admin_user():
    db = get_db()
    users = db["users"]

    email = settings.admin_email.strip().lower()
    password = settings.admin_password

    if not email or not password:
        return

    existing = await users.find_one({"email": email}, collation=EMAIL_COLLATION)

    if existing:
        return

    doc = {
        "email": email,
        "name": "Administrator",
        "password_hash": hash_password(password),
        "role": Role.ADMIN.value,
        "created_at": datetime.now(timezone.utc),
    }

    try:
        result = await users.insert_one(doc)
    except DuplicateKeyError:
        existing = await users.find_one({"email": email}, collation=EMAIL_COLLATION)
        if existing:
            return
        raise
    return UserPublic(
        id=str(result.inserted_id),
        email=doc["email"],
        name=doc["name"],
        role=Role.ADMIN,
    )


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
async def register(payload: UserCreate):
    db = get_db()
    users = db["users"]

    email = payload.email.lower()
    if await users.find_one({"email": email}, collation=EMAIL_COLLATION):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists")

    role = _resolve_role(email)
    doc = {
        "email": email,
        "name": payload.name.strip(),
        "password_hash": hash_password(payload.password),
        "role": role.value,
        "created_at": datetime.now(timezone.utc),
    }
    try:
        result = await users.insert_one(doc)
    except DuplicateKeyError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        ) from None
    return UserPublic(id=str(result.inserted_id), email=email, name=doc["name"], role=role)


@router.post("/login", response_model=TokenResponse)
async def login(payload: LoginRequest):
    db = get_db()
    users = db["users"]

    user = await users.find_one({"email": payload.email.lower()}, collation=EMAIL_COLLATION)
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    role = Role(user.get("role", Role.USER.value))
    token = create_access_token(
        subject=str(user["_id"]),
        extra={"email": user["email"], "role": role.value},
    )
    return TokenResponse(access_token=token, role=role)


@router.get("/auth/sso/login", include_in_schema=False)
async def sso_login(request: Request, return_to: str | None = None, intent: Literal["login", "register"] = "login"):
    if not settings.oidc_enabled:
        return _sso_error_redirect(request, "unavailable")
    client = _oidc_client()
    request.session.clear()
    request.session["sso_return_to"] = _safe_return_to(return_to)
    request.session["sso_intent"] = intent
    try:
        return await client.authorize_redirect(request, settings.oidc_redirect_uri)
    except (OAuthError, HTTPError, ValueError):
        return _sso_error_redirect(request, "authentication_failed")


@router.get("/auth/sso/callback", name="sso_callback", include_in_schema=False)
async def sso_callback(request: Request):
    client = _oidc_client()
    try:
        token = await client.authorize_access_token(request)
    except (OAuthError, JoseError, HTTPError, ValueError):
        return _sso_error_redirect(request, "authentication_failed")

    userinfo = token.get("userinfo")
    if not isinstance(userinfo, dict):
        return _sso_error_redirect(request, "authentication_failed")

    email = _verified_email(userinfo)
    if not email:
        return _sso_error_redirect(request, "email_unverified")

    db = get_db()
    users = db["users"]
    user = await users.find_one({"email": email}, collation=EMAIL_COLLATION)
    if not user:
        intent = request.session.pop("sso_intent", "login")
        if intent != "register":
            return _sso_error_redirect(request, "account_not_found")

        name = userinfo.get("name")
        if not isinstance(name, str) or not name.strip():
            name = email.split("@", 1)[0]
        role = _resolve_role(email)
        doc = {
            "email": email,
            "name": name.strip()[:80],
            "password_hash": hash_password(secrets.token_urlsafe(48)),
            "role": role.value,
            "created_at": datetime.now(timezone.utc),
        }
        try:
            result = await users.insert_one(doc)
            user = {**doc, "_id": result.inserted_id}
        except DuplicateKeyError:
            user = await users.find_one({"email": email}, collation=EMAIL_COLLATION)
            if not user:
                raise

    role = Role(user.get("role", Role.USER.value))
    access_token = create_access_token(
        subject=str(user["_id"]),
        extra={"email": user["email"], "role": role.value},
    )
    return_to = _safe_return_to(request.session.pop("sso_return_to", None))
    request.session.clear()
    fragment = urlencode({"access_token": access_token, "return_to": return_to or ""})
    return RedirectResponse(
        f"{_frontend_login_url()}#{fragment}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


async def get_user_by_id(user_id: str):
    db = get_db()
    users = db["users"]
    try:
        oid = ObjectId(user_id)
    except Exception:
        return None
    return await users.find_one({"_id": oid})
