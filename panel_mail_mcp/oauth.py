"""Stateless OAuth 2.0 + PKCE layer for protecting the remote /mcp endpoint.

Streamlined single-layer OAuth flow:
  - GET /authorize validates client_id, redirect_uri, and PKCE parameters, then
    immediately issues a single-use authorization code and redirects (302) with
    no secondary manual password form.
  - POST /token strictly verifies OAUTH_CLIENT_ID + OAUTH_CLIENT_SECRET + PKCE
    code_verifier + JTI replay protection before issuing access/refresh tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections import OrderedDict
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from .config import (
    ACCESS_TOKEN_TTL_SECONDS,
    AUTH_CODE_TTL_SECONDS,
    MAX_USED_CODES,
    REFRESH_TOKEN_TTL_SECONDS,
    AppConfig,
    get_public_base_url,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def _derive_signing_key(secret: str, purpose: str) -> bytes:
    return hmac.new(
        secret.encode("utf-8"),
        f"xui-mcp-oauth-v1:{purpose}".encode("utf-8"),
        hashlib.sha256,
    ).digest()


def sign_token(secret: str, purpose: str, payload: dict[str, Any]) -> str:
    body = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    key = _derive_signing_key(secret, purpose)
    sig = _b64url_encode(hmac.new(key, body.encode("ascii"), hashlib.sha256).digest())
    return f"{body}.{sig}"


def verify_token(secret: str, purpose: str, token: str) -> dict[str, Any] | None:
    if not token or "." not in token:
        return None
    parts = token.split(".")
    if len(parts) != 2:
        return None
    body, sig = parts
    key = _derive_signing_key(secret, purpose)
    expected_sig = _b64url_encode(
        hmac.new(key, body.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(sig, expected_sig):
        return None
    try:
        payload = json.loads(_b64url_decode(body).decode("utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    exp = payload.get("exp")
    if not isinstance(exp, (int, float)) or time.time() >= exp:
        return None
    return payload


class ReplayCache:
    """In-memory bounded replay guard for authorization code JTIs."""

    def __init__(self, max_entries: int = MAX_USED_CODES) -> None:
        self._max_entries = max_entries
        self._entries: OrderedDict[str, float] = OrderedDict()

    def mark_used_if_fresh(self, jti: str, exp: float) -> bool:
        now = time.time()
        expired = [k for k, v in self._entries.items() if v <= now]
        for k in expired:
            self._entries.pop(k, None)
        if jti in self._entries:
            return False
        self._entries[jti] = exp
        self._entries.move_to_end(jti)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)
        return True


def _verify_pkce(
    code_verifier: str | None,
    code_challenge: str | None,
    code_challenge_method: str | None,
) -> bool:
    if not code_challenge:
        return True
    if not code_verifier:
        return False
    method = (code_challenge_method or "plain").strip()
    if method == "S256":
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        computed = _b64url_encode(digest)
        return hmac.compare_digest(computed, code_challenge)
    if method == "plain":
        return hmac.compare_digest(code_verifier, code_challenge)
    return False


def _is_allowed_redirect_uri(redirect_uri: str) -> bool:
    if not redirect_uri:
        return False
    parsed = urlsplit(redirect_uri)
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1"}:
        return True
    return False


def _append_query_params(url: str, params: dict[str, str]) -> str:
    parsed = urlsplit(url)
    existing = parse_qsl(parsed.query, keep_blank_values=True)
    existing.extend(params.items())
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(existing), parsed.fragment)
    )


def _extract_client_credentials(
    request: Request, params: dict[str, str]
) -> tuple[str, str]:
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("basic "):
        encoded = auth_header[6:].strip()
        try:
            decoded = base64.b64decode(encoded).decode("utf-8")
        except Exception:
            return "", ""
        if ":" in decoded:
            cid, csecret = decoded.split(":", 1)
            return cid, csecret
    return params.get("client_id", ""), params.get("client_secret", "")


def _oauth_json_error(
    error: str, description: str, status_code: int = 400
) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


def _issue_token_pair(config: AppConfig, client_id: str, scope: str) -> dict[str, Any]:
    now = int(time.time())
    access_token = sign_token(
        config.signing_secret,
        "at",
        {
            "typ": "at",
            "sub": "admin",
            "cid": client_id,
            "scope": scope,
            "iat": now,
            "exp": now + ACCESS_TOKEN_TTL_SECONDS,
        },
    )
    refresh_token = sign_token(
        config.signing_secret,
        "rt",
        {
            "typ": "rt",
            "sub": "admin",
            "cid": client_id,
            "scope": scope,
            "jti": secrets.token_urlsafe(12),
            "iat": now,
            "exp": now + REFRESH_TOKEN_TTL_SECONDS,
        },
    )
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECONDS,
        "refresh_token": refresh_token,
        "scope": scope,
    }


class OAuthBearerGuard:
    """Protects the mounted /mcp ASGI app with OAuth 2.0 Bearer verification."""

    def __init__(self, inner: ASGIApp, config: AppConfig) -> None:
        self._inner = inner
        self._config = config

    def _is_authorized(self, auth_header: str) -> bool:
        if not auth_header.lower().startswith("bearer "):
            return False
        token = auth_header[7:].strip()
        if not token:
            return False

        payload = verify_token(self._config.signing_secret, "at", token)
        if payload and payload.get("typ") == "at":
            return True

        if self._config.allow_static_bearer and hmac.compare_digest(
            token, self._config.mcp_auth_token
        ):
            return True

        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._inner(scope, receive, send)
            return

        request = Request(scope, receive=receive)
        if self._is_authorized(request.headers.get("authorization", "")):
            await self._inner(scope, receive, send)
            return

        base_url = get_public_base_url(request, self._config)
        metadata_url = f"{base_url}/.well-known/oauth-protected-resource"
        response = JSONResponse(
            {
                "error": "unauthorized",
                "error_description": "OAuth 2.0 Bearer access token required.",
            },
            status_code=401,
            headers={
                "WWW-Authenticate": (
                    f'Bearer realm="mcp", resource_metadata="{metadata_url}"'
                ),
                "Cache-Control": "no-store",
            },
        )
        await response(scope, receive, send)


class McpPathNormalizer:
    """Rewrite exact /mcp requests to /mcp/ internally so Starlette never emits 307."""

    def __init__(self, inner: ASGIApp) -> None:
        self._inner = inner

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope.get("path") == "/mcp":
            scope = dict(scope)
            scope["path"] = "/mcp/"
            if "raw_path" in scope:
                scope["raw_path"] = b"/mcp/"
        await self._inner(scope, receive, send)


def build_oauth_routes(cfg: AppConfig, replay_cache: ReplayCache) -> list[Route]:
    """Create RFC 9728 / RFC 8414 metadata, auto-issuing /authorize, /token, /register routes."""

    async def protected_resource_metadata(request: Request) -> JSONResponse:
        base_url = get_public_base_url(request, cfg)
        return JSONResponse(
            {
                "resource": f"{base_url}/mcp",
                "authorization_servers": [base_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["read"],
            },
            headers={"Cache-Control": "public, max-age=300"},
        )

    async def authorization_server_metadata(request: Request) -> JSONResponse:
        base_url = get_public_base_url(request, cfg)
        doc: dict[str, Any] = {
            "issuer": base_url,
            "authorization_endpoint": f"{base_url}/authorize",
            "token_endpoint": f"{base_url}/token",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256", "plain"],
            "token_endpoint_auth_methods_supported": [
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": ["read"],
        }
        if cfg.allow_dcr:
            doc["registration_endpoint"] = f"{base_url}/register"
        return JSONResponse(doc, headers={"Cache-Control": "public, max-age=300"})

    async def authorize_endpoint(request: Request) -> Response:
        q = request.query_params
        response_type = q.get("response_type", "").strip()
        client_id = q.get("client_id", "").strip()
        redirect_uri = q.get("redirect_uri", "").strip()
        state = q.get("state", "")
        scope = q.get("scope", "read").strip() or "read"
        code_challenge = q.get("code_challenge", "").strip()
        code_challenge_method = q.get("code_challenge_method", "").strip()

        if response_type != "code":
            return _oauth_json_error(
                "unsupported_response_type", "Only response_type=code is supported."
            )
        if not hmac.compare_digest(client_id, cfg.oauth_client_id):
            return _oauth_json_error("invalid_client", "Unknown client_id.")
        if not _is_allowed_redirect_uri(redirect_uri):
            return _oauth_json_error(
                "invalid_request", "redirect_uri must be https or localhost."
            )
        if code_challenge and code_challenge_method not in {"", "S256", "plain"}:
            return _oauth_json_error(
                "invalid_request", "Unsupported code_challenge_method."
            )

        now = int(time.time())
        code_payload = {
            "typ": "code",
            "cid": client_id,
            "ruri": redirect_uri,
            "cc": code_challenge,
            "ccm": code_challenge_method or ("plain" if code_challenge else ""),
            "scope": scope,
            "jti": secrets.token_urlsafe(12),
            "exp": now + AUTH_CODE_TTL_SECONDS,
        }
        code = sign_token(cfg.signing_secret, "code", code_payload)
        params = {"code": code}
        if state:
            params["state"] = state
        return RedirectResponse(
            _append_query_params(redirect_uri, params),
            status_code=302,
            headers={"Cache-Control": "no-store"},
        )

    async def token_endpoint(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "").lower()
        params: dict[str, str] = {}
        if "application/json" in content_type:
            try:
                raw_json = await request.json()
                if isinstance(raw_json, dict):
                    params = {
                        str(k): str(v) for k, v in raw_json.items() if v is not None
                    }
            except Exception:
                return _oauth_json_error("invalid_request", "Invalid JSON body.")
        else:
            form = await request.form()
            params = {str(k): str(v) for k, v in form.items()}

        client_id, client_secret = _extract_client_credentials(request, params)
        if not hmac.compare_digest(
            client_id, cfg.oauth_client_id
        ) or not hmac.compare_digest(client_secret, cfg.oauth_client_secret):
            return _oauth_json_error(
                "invalid_client",
                "Invalid client_id or client_secret.",
                status_code=401,
            )

        grant_type = params.get("grant_type", "").strip()
        if grant_type == "authorization_code":
            code = params.get("code", "").strip()
            redirect_uri = params.get("redirect_uri", "").strip()
            code_verifier = params.get("code_verifier", "").strip() or None

            payload = verify_token(cfg.signing_secret, "code", code)
            if not payload or payload.get("typ") != "code":
                return _oauth_json_error(
                    "invalid_grant", "Invalid or expired authorization code."
                )
            if not hmac.compare_digest(str(payload.get("cid", "")), client_id):
                return _oauth_json_error(
                    "invalid_grant", "Authorization code client mismatch."
                )
            if redirect_uri and not hmac.compare_digest(
                str(payload.get("ruri", "")), redirect_uri
            ):
                return _oauth_json_error("invalid_grant", "redirect_uri mismatch.")
            if not _verify_pkce(
                code_verifier, payload.get("cc") or None, payload.get("ccm") or None
            ):
                return _oauth_json_error(
                    "invalid_grant", "PKCE code_verifier check failed."
                )

            jti = str(payload.get("jti", ""))
            exp = float(payload.get("exp", 0))
            if jti and not replay_cache.mark_used_if_fresh(jti, exp):
                return _oauth_json_error(
                    "invalid_grant", "Authorization code already used."
                )

            scope = str(payload.get("scope", "read")) or "read"
            return JSONResponse(
                _issue_token_pair(cfg, client_id, scope),
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        if grant_type == "refresh_token":
            refresh_token = params.get("refresh_token", "").strip()
            payload = verify_token(cfg.signing_secret, "rt", refresh_token)
            if not payload or payload.get("typ") != "rt":
                return _oauth_json_error(
                    "invalid_grant", "Invalid or expired refresh_token."
                )
            if not hmac.compare_digest(str(payload.get("cid", "")), client_id):
                return _oauth_json_error(
                    "invalid_grant", "refresh_token client mismatch."
                )
            scope = str(payload.get("scope", "read")) or "read"
            return JSONResponse(
                _issue_token_pair(cfg, client_id, scope),
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        return _oauth_json_error(
            "unsupported_grant_type",
            "Supported grant types: authorization_code, refresh_token.",
        )

    async def register_endpoint(request: Request) -> JSONResponse:
        if not cfg.allow_dcr:
            return _oauth_json_error(
                "invalid_request",
                "Dynamic client registration is disabled; use configured static OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET.",
                status_code=501,
            )
        try:
            body = await request.json()
        except Exception:
            body = {}
        redirect_uris = body.get("redirect_uris") if isinstance(body, dict) else []
        if not isinstance(redirect_uris, list):
            redirect_uris = []
        return JSONResponse(
            {
                "client_id": cfg.oauth_client_id,
                "client_secret": cfg.oauth_client_secret,
                "client_id_issued_at": int(time.time()),
                "redirect_uris": redirect_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "client_secret_post",
            },
            status_code=201,
            headers={"Cache-Control": "no-store"},
        )

    return [
        Route(
            "/.well-known/oauth-protected-resource",
            protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-protected-resource/mcp",
            protected_resource_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/oauth-authorization-server",
            authorization_server_metadata,
            methods=["GET"],
        ),
        Route(
            "/.well-known/openid-configuration",
            authorization_server_metadata,
            methods=["GET"],
        ),
        Route("/authorize", authorize_endpoint, methods=["GET"]),
        Route("/token", token_endpoint, methods=["POST"]),
        Route("/register", register_endpoint, methods=["POST"]),
    ]
