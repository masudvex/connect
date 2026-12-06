"""Authentication primitives: password hashing, session tokens, CSRF, rate limiting."""
import base64
import hashlib
import hmac
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import jwt

from .config import settings

# ---------------------------------------------------------------- passwords
_N, _R, _P = 2**15, 8, 1  # scrypt cost parameters (~32 MiB, tens of ms)


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, dklen=32, maxmem=128 * 1024 * 1024
    )


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = _scrypt(password, salt, _N, _R, _P)
    b64 = lambda b: base64.b64encode(b).decode()
    return f"scrypt${_N}${_R}${_P}${b64(salt)}${b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, digest = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = base64.b64decode(digest)
        actual = _scrypt(password, base64.b64decode(salt), int(n), int(r), int(p))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# Verified against when the account doesn't exist, so timing doesn't reveal it.
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))

# ------------------------------------------------------------ session (JWT)
_ALGO = "HS256"


def create_session_token(user_id: int, token_version: int) -> str:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(user_id),
        "tv": token_version,
        "iat": now,
        "exp": now + timedelta(hours=settings.session_hours),
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(claims, settings.secret_key, algorithm=_ALGO)


def decode_session_token(token: str) -> dict | None:
    """Return {'uid': int, 'tv': int} for a valid token, else None."""
    try:
        claims = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[_ALGO],  # pinned: rejects 'none' / algorithm confusion
            options={"require": ["exp", "sub", "tv"]},
        )
        return {"uid": int(claims["sub"]), "tv": int(claims["tv"])}
    except (jwt.PyJWTError, ValueError, TypeError):
        return None


# --------------------------------------------------------------------- CSRF
def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def csrf_ok(cookie_value: str | None, form_value: str | None) -> bool:
    if not cookie_value or not form_value:
        return False
    return hmac.compare_digest(cookie_value.encode(), form_value.encode())


# -------------------------------------------------------------- share tokens
def new_share_token() -> str:
    return secrets.token_urlsafe(24)  # 192 bits


# ------------------------------------------------------------- rate limiting
class RateLimiter:
    """Sliding-window limiter (in-memory; use Redis if you run multiple workers)."""

    def __init__(self, limit: int, window_seconds: int, clock=time.monotonic) -> None:
        self.limit, self.window, self._clock = limit, window_seconds, clock
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> list[float]:
        cutoff = self._clock() - self.window
        hits = [t for t in self._hits.get(key, []) if t > cutoff]
        if hits:
            self._hits[key] = hits
        else:
            self._hits.pop(key, None)
        return hits

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key)) >= self.limit

    def hit(self, key: str) -> None:
        with self._lock:
            self._recent(key)
            self._hits.setdefault(key, []).append(self._clock())

    def reset(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)
