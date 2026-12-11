"""Configuration and OS-aware path/permission management for the local service."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from platformdirs import user_data_dir

logger = logging.getLogger("descrypt.service")

SERVICE_VERSION = "1.0.0"
DEFAULT_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB


def _default_data_dir() -> Path:
    env_dir = os.environ.get("DESCRYPT_DATA_DIR")
    if env_dir:
        return Path(env_dir)
    return Path(user_data_dir("DeScrypt", "DeScrypt"))


def _parse_allowed_origins() -> tuple[str, ...]:
    raw = os.environ.get("DESCRYPT_ALLOWED_ORIGINS", "")
    return tuple(item.strip() for item in raw.split(",") if item.strip())


@dataclass
class ServiceConfig:
    """Configuration for DeScrypt local FastAPI service and quarantine store."""

    host: str = field(default_factory=lambda: os.environ.get("DESCRYPT_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.environ.get("DESCRYPT_PORT", "8765")))
    allow_unsafe_bind: bool = False
    max_upload_bytes: int = field(
        default_factory=lambda: int(
            os.environ.get("DESCRYPT_MAX_UPLOAD_BYTES", str(DEFAULT_MAX_UPLOAD_BYTES))
        )
    )
    scan_timeout_sec: float = field(
        default_factory=lambda: float(os.environ.get("DESCRYPT_SCAN_TIMEOUT_SEC", "15.0"))
    )
    retention_days: int = field(
        default_factory=lambda: int(os.environ.get("DESCRYPT_RETENTION_DAYS", "7"))
    )
    rate_limit_per_min: int = field(
        default_factory=lambda: int(os.environ.get("DESCRYPT_RATE_LIMIT_PER_MIN", "30"))
    )
    max_concurrent_workers: int = 2
    allowed_origins: tuple[str, ...] = field(default_factory=_parse_allowed_origins)
    debug_docs: bool = field(
        default_factory=lambda: os.environ.get("DESCRYPT_DEBUG_DOCS", "").lower() in {"1", "true", "yes"}
    )
    lab_mode: bool = field(
        default_factory=lambda: os.environ.get("DESCRYPT_LAB_MODE", "true").lower() in {"1", "true", "yes"}
    )
    data_dir: Path = field(default_factory=_default_data_dir)

    @property
    def quarantine_dir(self) -> Path:
        return self.data_dir / "quarantine"

    @property
    def db_dir(self) -> Path:
        return self.data_dir / "db"

    @property
    def db_path(self) -> Path:
        return self.db_dir / "descrypt.sqlite"

    @property
    def token_path(self) -> Path:
        return self.data_dir / "token"

    def validate_bind_host(self) -> None:
        """Refuse non-loopback binds (e.g. 0.0.0.0) unless explicitly overridden."""
        loopback_hosts = {"127.0.0.1", "localhost", "::1"}
        if self.host not in loopback_hosts and not self.allow_unsafe_bind:
            raise ValueError(
                f"Refusing to bind to non-loopback host '{self.host}'. "
                "Use 127.0.0.1 or pass --i-know-this-is-unsafe explicitly."
            )

    def ensure_directories(self) -> None:
        """Create quarantine and database directories with owner-only permissions where supported."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.db_dir.mkdir(parents=True, exist_ok=True)

        if os.name == "nt":
            logger.warning(
                "Running on Windows: POSIX chmod 0700/0600 permissions cannot fully enforce "
                "owner-only ACLs on '%s'. Ensure user-profile directory ACLs are intact.",
                self.data_dir,
            )
        else:
            for d in (self.data_dir, self.quarantine_dir, self.db_dir):
                try:
                    os.chmod(d, 0o700)
                except OSError as exc:
                    logger.warning("Could not chmod 0700 on %s: %s", d, exc)
