# SPDX-License-Identifier: AGPL-3.0-or-later
"""Dual-ingress authentication: per-user Bearer tokens + WAN Cloudflare Access JWT."""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
import time
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import HTTPException, Request, status

from .config import CloudflareAccessConfig, UserConfig

_ALLOWED_JWT_ALGS = ("RS256", "RS384", "RS512", "ES256", "ES384", "ES512")


@dataclass(frozen=True)
class AuthenticatedCaller:
    username: str
    ingress: str
    cf_subject: str | None = None


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class TokenAuthenticator:
    """Constant-time SHA-256 Bearer token verifier."""

    def __init__(self, users: dict[str, UserConfig]):
        self._users = list(users.values())

    def verify_bearer(self, authorization_header: str | None) -> str:
        if not authorization_header:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="缺少 Authorization Bearer 凭据",
            )
        parts = authorization_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authorization 头格式必须为 Bearer <token>",
            )
        candidate_digest = hash_token(parts[1].strip())
        matched: str | None = None
        # Compare against every configured user to avoid timing leaks on username order.
        for user in self._users:
            if hmac.compare_digest(candidate_digest, user.token_sha256):
                matched = user.name
        if matched is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer 凭据无效",
            )
        return matched


def _default_fetch_jwks(url: str, timeout: float = 10.0) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "User-Agent": "bambu-print-gateway/0.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class CloudflareAccessVerifier:
    """Verifies Cloudflare Access JWT assertions on the WAN listener."""

    def __init__(
        self,
        config: CloudflareAccessConfig,
        *,
        jwks_fetcher: Callable[[str], dict[str, Any]] | None = None,
        clock: Callable[[], float] | None = None,
    ):
        self._config = config
        self._fetcher = jwks_fetcher or _default_fetch_jwks
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._loaded_at: float = 0.0
        self._last_refresh_attempt: float = 0.0

    @property
    def enabled(self) -> bool:
        return self._config.enabled

    @property
    def certs_url(self) -> str:
        return f"https://{self._config.team_domain}/cdn-cgi/access/certs"

    @property
    def expected_issuer(self) -> str:
        return f"https://{self._config.team_domain}"

    def _load_keys(self, force: bool = False) -> dict[str, Any]:
        now = self._clock()
        with self._lock:
            expired = (now - self._loaded_at) >= self._config.jwks_cache_seconds
            if not self._keys or expired or (force and (now - self._last_refresh_attempt) >= 30.0):
                self._last_refresh_attempt = now
                try:
                    payload = self._fetcher(self.certs_url)
                except Exception as exc:
                    if self._keys and not expired:
                        return dict(self._keys)
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="无法获取 Cloudflare Access 公钥以验证外网请求",
                    ) from exc
                raw_keys = payload.get("keys")
                if not isinstance(raw_keys, list) or not raw_keys:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Cloudflare Access JWKS 响应无效",
                    )
                parsed: dict[str, Any] = {}
                for jwk in raw_keys:
                    if not isinstance(jwk, dict) or not jwk.get("kid"):
                        continue
                    try:
                        parsed[str(jwk["kid"])] = jwt.PyJWK.from_dict(jwk).key
                    except Exception:
                        continue
                if not parsed:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Cloudflare Access JWKS 中无可用公钥",
                    )
                self._keys = parsed
                self._loaded_at = now
            return dict(self._keys)

    def verify_assertion(self, assertion: str | None) -> str:
        if not self._config.enabled:
            return ""
        if not assertion or not assertion.strip():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="外网入口要求有效的 Cloudflare Access 认证",
            )
        token = assertion.strip()
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cloudflare Access JWT 头部无效",
            ) from exc

        alg = header.get("alg")
        kid = header.get("kid")
        if alg not in _ALLOWED_JWT_ALGS or not kid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cloudflare Access JWT 签名算法或 kid 不受支持",
            )

        keys = self._load_keys(force=False)
        key = keys.get(str(kid))
        if key is None:
            keys = self._load_keys(force=True)
            key = keys.get(str(kid))
        if key is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cloudflare Access JWT 签名密钥未匹配",
            )

        try:
            claims = jwt.decode(
                token,
                key=key,
                algorithms=[alg],
                audience=self._config.aud,
                issuer=self.expected_issuer,
                options={"require": ["exp", "iss", "aud"]},
            )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cloudflare Access JWT 校验失败或已过期",
            ) from exc

        return str(claims.get("common_name") or claims.get("email") or claims.get("sub") or "cf-access")


def _sanitize_caller(raw: str | None) -> str:
    if not raw:
        return "trusted-client"
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in raw.strip())
    cleaned = cleaned.strip("._-")[:32]
    return cleaned or "trusted-client"


def authenticate_request(
    request: Request,
    *,
    ingress: str,
    auth_mode: str,
    token_auth: TokenAuthenticator,
    cf_verifier: CloudflareAccessVerifier,
) -> AuthenticatedCaller:
    cf_subject: str | None = None
    if ingress == "wan" and cf_verifier.enabled:
        cf_subject = cf_verifier.verify_assertion(request.headers.get("Cf-Access-Jwt-Assertion"))
    if auth_mode == "none":
        username = _sanitize_caller(request.headers.get("X-Caller"))
        return AuthenticatedCaller(username=username, ingress=ingress, cf_subject=cf_subject)
    username = token_auth.verify_bearer(request.headers.get("Authorization"))
    return AuthenticatedCaller(username=username, ingress=ingress, cf_subject=cf_subject)
