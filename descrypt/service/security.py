"""Authentication, Host/Origin DNS-rebinding defenses, and rate limiting."""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections import deque
from pathlib import Path

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from descrypt.service.config import ServiceConfig

_BEARER_SCHEME = HTTPBearer(auto_error=False)


def ensure_token(token_path: Path) -> str:
    """Load or generate a cryptographically random bearer token with 0600 mode."""
    token_path.parent.mkdir(parents=True, exist_ok=True)
    if token_path.exists():
        token = token_path.read_text(encoding="utf-8").strip()
        if token:
            return token

    token = secrets.token_urlsafe(32)
    with token_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(token + "\n")
    if os.name != "nt":
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
    return token


class RateLimiter:
    """Thread-safe sliding-window rate limiter for scan requests."""

    def __init__(self, max_per_minute: int = 30) -> None:
        self.max_per_minute = max(1, int(max_per_minute))
        self._events: deque[float] = deque()
        self._lock = threading.Lock()

    def allow(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            if len(self._events) >= self.max_per_minute:
                return False
            self._events.append(now)
            return True


def is_allowed_host(host_header: str | None, config: ServiceConfig) -> bool:
    """Enforce strict localhost:<port> / 127.0.0.1:<port> Host header check."""
    if not host_header:
        return False
    cleaned = host_header.strip().lower()
    allowed = {
        f"127.0.0.1:{config.port}",
        f"localhost:{config.port}",
    }
    if config.port in {80, 443}:
        allowed.update({"127.0.0.1", "localhost"})
    return cleaned in allowed


def is_allowed_origin(origin_header: str | None, config: ServiceConfig) -> bool:
    """Allow requests without Origin (CLI/clients) or strictly allowlisted origins."""
    if origin_header is None:
        return True
    cleaned = origin_header.strip()
    if not cleaned:
        return False
    return cleaned in config.allowed_origins


def require_bearer_token(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),
) -> None:
    """FastAPI dependency validating Bearer token using constant-time comparison."""
    expected: str = request.app.state.token
    if creds is None or creds.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not secrets.compare_digest(creds.credentials, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
