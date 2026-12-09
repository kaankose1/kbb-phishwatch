"""Tek kullanıcılı panel kimlik doğrulaması: parola + (opsiyonel) TOTP, CSRF, giriş hız sınırı."""

from __future__ import annotations

import hmac
import logging
import secrets
import threading
import time
from collections import defaultdict

import pyotp
from fastapi import HTTPException, Request

from app.core.config import get_settings

log = logging.getLogger(__name__)

MAX_FAILS = 5
WINDOW_SECONDS = 15 * 60


class LoginRequired(Exception):
    pass


class _RateLimiter:
    """Redis varsa onu, yoksa bellek içi sayacı kullanır."""

    def __init__(self) -> None:
        self._mem: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()
        self._redis = None
        try:
            import redis

            client = redis.Redis.from_url(get_settings().redis_url, socket_timeout=1)
            client.ping()
            self._redis = client
        except Exception:
            self._redis = None

    def blocked(self, key: str) -> bool:
        if self._redis is not None:
            try:
                return int(self._redis.get(f"loginfail:{key}") or 0) >= MAX_FAILS
            except Exception:
                log.warning("Redis erişilemedi; bellek içi giriş sınırlayıcı kullanılıyor")
        with self._lock:
            now = time.time()
            self._mem[key] = [t for t in self._mem[key] if now - t < WINDOW_SECONDS]
            return len(self._mem[key]) >= MAX_FAILS

    def fail(self, key: str) -> None:
        if self._redis is not None:
            try:
                pipe = self._redis.pipeline()
                pipe.incr(f"loginfail:{key}")
                pipe.expire(f"loginfail:{key}", WINDOW_SECONDS)
                pipe.execute()
                return
            except Exception:
                log.warning("Redis erişilemedi; bellek içi giriş sınırlayıcı kullanılıyor")
        with self._lock:
            self._mem[key].append(time.time())

    def reset(self, key: str) -> None:
        if self._redis is not None:
            try:
                self._redis.delete(f"loginfail:{key}")
            except Exception:
                log.warning("Redis erişilemedi; bellek içi giriş sınırlayıcı kullanılıyor")
        with self._lock:
            self._mem.pop(key, None)


_limiter: _RateLimiter | None = None


def limiter() -> _RateLimiter:
    global _limiter
    if _limiter is None:
        _limiter = _RateLimiter()
    return _limiter


def totp_enabled() -> bool:
    return bool(get_settings().admin_totp_secret)


def check_credentials(username: str, password: str, totp_code: str) -> bool:
    s = get_settings()
    if not s.admin_password:
        return False  # parola tanımlanmamışsa giriş kapalı
    ok_user = hmac.compare_digest(username.encode(), s.admin_username.encode())
    ok_pass = hmac.compare_digest(password.encode(), s.admin_password.encode())
    ok_totp = True
    if s.admin_totp_secret:
        ok_totp = pyotp.TOTP(s.admin_totp_secret).verify(totp_code.strip().replace(" ", ""), valid_window=1)
    return ok_user and ok_pass and ok_totp


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        request.session["csrf"] = tok
    return tok


def verify_csrf(request: Request, token: str) -> None:
    expected = request.session.get("csrf")
    if not expected or not token or not hmac.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Geçersiz form anahtarı (CSRF). Sayfayı yenileyip tekrar deneyin.")


def current_user(request: Request) -> str:
    user = request.session.get("user")
    login_at = request.session.get("login_at", 0)
    if not user or time.time() - login_at > get_settings().session_max_age_hours * 3600:
        request.session.clear()
        raise LoginRequired()
    return user
