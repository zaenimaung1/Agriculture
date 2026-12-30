import asyncio
import base64
import hashlib
from urllib.parse import parse_qs, urlsplit

import pytest
from authlib.integrations.base_client.errors import OAuthError
from authlib.integrations.starlette_client import OAuth
from bson import ObjectId
from pymongo import ASCENDING
from starlette.requests import Request

from app.core.security import decode_token
from app.routers import auth


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/admin/documents?tab=all", "/admin/documents?tab=all"),
        ("https://attacker.example", None),
        ("//attacker.example", None),
        ("//[", None),
        ("/\\attacker.example", None),
        ("/bad\x00path", None),
        (None, None),
    ],
)
def test_safe_return_to_only_accepts_local_paths(value, expected):
    assert auth._safe_return_to(value) == expected


def test_verified_email_requires_true_claim_and_normalizes_address():
    assert auth._verified_email({"email": "Farmer@Example.com", "email_verified": True}) == "farmer@example.com"
    assert auth._verified_email({"email": "farmer@example.com", "email_verified": "true"}) is None
    assert auth._verified_email({"email": "farmer@example.com", "email_verified": False}) is None


def test_sso_callback_reuses_existing_account_role_and_return_target(monkeypatch):
    user_id = ObjectId()
    existing_user = {
        "_id": user_id,
        "email": "farmer@example.com",
        "role": "admin",
    }

    class FakeRequest:
        session = {"sso_return_to": "/admin/documents"}
        query_params = {}
        scope = {"method": "GET"}

    class FakeClient:
        async def authorize_access_token(self, request):
            return {
                "userinfo": {
                    "email": "FARMER@example.com",
                    "email_verified": True,
                }
            }

    class FakeUsers:
        async def find_one(self, query, **kwargs):
            assert query == {"email": "farmer@example.com"}
            assert kwargs["collation"] == auth.EMAIL_COLLATION
            return existing_user

    class FakeDatabase:
        def __getitem__(self, collection):
            assert collection == "users"
            return FakeUsers()

    monkeypatch.setattr(auth, "_oidc_client", lambda: FakeClient())
    monkeypatch.setattr(auth, "get_db", lambda: FakeDatabase())
    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")

    response = asyncio.run(auth.sso_callback(FakeRequest()))
    redirect = urlsplit(response.headers["location"])
    fragment = parse_qs(redirect.fragment)
    claims = decode_token(fragment["access_token"][0])

    assert redirect.path == "/login"
    assert fragment["return_to"] == ["/admin/documents"]
    assert claims["sub"] == str(user_id)
    assert claims["email"] == "farmer@example.com"
    assert claims["role"] == "admin"


def test_sso_callback_rejects_unverified_email_before_user_lookup(monkeypatch):
    class FakeRequest:
        session = {}
        query_params = {}
        scope = {"method": "GET"}

    class FakeClient:
        async def authorize_access_token(self, request):
            return {
                "userinfo": {
                    "email": "farmer@example.com",
                    "email_verified": False,
                }
            }

    def unexpected_db_access():
        raise AssertionError("Unverified identities must not access the user collection")

    monkeypatch.setattr(auth, "_oidc_client", lambda: FakeClient())
    monkeypatch.setattr(auth, "get_db", unexpected_db_access)
    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")

    response = asyncio.run(auth.sso_callback(FakeRequest()))

    assert "sso_error=email_unverified" in response.headers["location"]


def test_sso_callback_does_not_create_unknown_accounts(monkeypatch):
    class FakeRequest:
        session = {}
        query_params = {}
        scope = {"method": "GET"}

    class FakeClient:
        async def authorize_access_token(self, request):
            return {
                "userinfo": {
                    "email": "new@example.com",
                    "email_verified": True,
                }
            }

    class FakeUsers:
        async def find_one(self, query, **kwargs):
            assert query == {"email": "new@example.com"}
            assert kwargs["collation"] == auth.EMAIL_COLLATION
            return None

        async def insert_one(self, document):
            raise AssertionError("SSO must not provision unknown accounts")

    class FakeDatabase:
        def __getitem__(self, collection):
            assert collection == "users"
            return FakeUsers()

    monkeypatch.setattr(auth, "_oidc_client", lambda: FakeClient())
    monkeypatch.setattr(auth, "get_db", lambda: FakeDatabase())
    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")

    response = asyncio.run(auth.sso_callback(FakeRequest()))

    assert "sso_error=account_not_found" in response.headers["location"]


def test_oidc_login_uses_pkce_and_nonce(monkeypatch):
    monkeypatch.setattr(auth.settings, "oidc_issuer_url", "https://issuer.example")
    monkeypatch.setattr(auth.settings, "oidc_client_id", "client-id")
    monkeypatch.setattr(auth.settings, "oidc_client_secret", "client-secret")
    monkeypatch.setattr(auth.settings, "oidc_redirect_uri", "https://app.example/api/v1/auth/sso/callback")
    monkeypatch.setattr(auth, "oauth", OAuth())

    client = auth._oidc_client()
    client._server_metadata_url = None
    client.server_metadata = {"authorization_endpoint": "https://issuer.example/authorize"}
    request = Request(
        {
            "type": "http",
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "path": "/api/v1/auth/sso/login",
            "raw_path": b"/api/v1/auth/sso/login",
            "query_string": b"",
            "headers": [],
            "server": ("app.example", 443),
            "client": ("127.0.0.1", 12345),
            "session": {},
        }
    )

    response = asyncio.run(client.authorize_redirect(request, auth.settings.oidc_redirect_uri))
    parameters = parse_qs(urlsplit(response.headers["location"]).query)
    state_data = request.session[f"_state_oidc_{parameters['state'][0]}"]["data"]
    expected_challenge = base64.urlsafe_b64encode(
        hashlib.sha256(state_data["code_verifier"].encode()).digest()
    ).decode().rstrip("=")

    assert parameters["code_challenge_method"] == ["S256"]
    assert parameters["code_challenge"] == [expected_challenge]
    assert parameters["nonce"] == [state_data["nonce"]]


def test_sso_callback_rejects_invalid_state(monkeypatch):
    class FakeRequest:
        session = {}
        query_params = {}
        scope = {"method": "GET"}

    class FakeClient:
        async def authorize_access_token(self, request):
            raise OAuthError(error="invalid_state")

    monkeypatch.setattr(auth, "_oidc_client", lambda: FakeClient())
    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")

    response = asyncio.run(auth.sso_callback(FakeRequest()))

    assert "sso_error=authentication_failed" in response.headers["location"]


def test_sso_start_redirects_back_when_provider_is_not_configured(monkeypatch):
    class FakeRequest:
        session = {}

    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")
    monkeypatch.setattr(auth.settings, "oidc_client_secret", "")

    response = asyncio.run(auth.sso_login(FakeRequest()))

    assert response.status_code == 303
    assert "sso_error=unavailable" in response.headers["location"]


def test_oidc_is_disabled_for_insecure_production_urls(monkeypatch):
    monkeypatch.setattr(auth.settings, "environment", "production")
    monkeypatch.setattr(auth.settings, "oidc_issuer_url", "https://issuer.example")
    monkeypatch.setattr(auth.settings, "oidc_client_id", "client-id")
    monkeypatch.setattr(auth.settings, "oidc_client_secret", "client-secret")
    monkeypatch.setattr(auth.settings, "oidc_redirect_uri", "http://app.example/callback")

    assert not auth.settings.oidc_enabled


def test_sso_registration_creates_account_with_existing_user_fields(monkeypatch):
    user_id = ObjectId()
    inserted = {}

    class FakeRequest:
        session = {"sso_intent": "register"}
        query_params = {}
        scope = {"method": "GET"}

    class FakeClient:
        async def authorize_access_token(self, request):
            return {
                "userinfo": {
                    "email": "NEW@example.com",
                    "email_verified": True,
                    "name": "New Farmer",
                }
            }

    class FakeUsers:
        async def find_one(self, query, **kwargs):
            assert query == {"email": "new@example.com"}
            assert kwargs["collation"] == auth.EMAIL_COLLATION
            return None

        async def insert_one(self, document):
            inserted.update(document)
            return type("InsertResult", (), {"inserted_id": user_id})()

    class FakeDatabase:
        def __getitem__(self, collection):
            assert collection == "users"
            return FakeUsers()

    monkeypatch.setattr(auth, "_oidc_client", lambda: FakeClient())
    monkeypatch.setattr(auth, "get_db", lambda: FakeDatabase())
    monkeypatch.setattr(auth.settings, "oidc_frontend_url", "http://localhost:5173")

    response = asyncio.run(auth.sso_callback(FakeRequest()))
    redirect = urlsplit(response.headers["location"])
    claims = decode_token(parse_qs(redirect.fragment)["access_token"][0])

    assert set(inserted) == {"email", "name", "password_hash", "role", "created_at"}
    assert inserted["email"] == "new@example.com"
    assert inserted["name"] == "New Farmer"
    assert inserted["password_hash"] != ""
    assert inserted["role"] == "user"
    assert claims["sub"] == str(user_id)
    assert claims["email"] == "new@example.com"
    assert claims["role"] == "user"


def test_email_uniqueness_index_uses_case_insensitive_collation(monkeypatch):
    created_index = {}

    class FakeUsers:
        async def create_index(self, keys, **options):
            created_index["keys"] = keys
            created_index["options"] = options

    class FakeDatabase:
        def __getitem__(self, collection):
            assert collection == "users"
            return FakeUsers()

    monkeypatch.setattr(auth, "get_db", lambda: FakeDatabase())

    asyncio.run(auth.ensure_user_email_index())

    assert created_index["keys"] == [("email", ASCENDING)]
    assert created_index["options"]["unique"] is True
    assert created_index["options"]["collation"] == auth.EMAIL_COLLATION
