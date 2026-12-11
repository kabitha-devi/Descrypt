"""Append-only audit logging helpers (never records raw file contents)."""

from __future__ import annotations

from typing import Any

from descrypt.service.db import QuarantineDB


def log_audit_event(
    db: QuarantineDB,
    *,
    action: str,
    item_id: str | None = None,
    sha256: str | None = None,
    verdict: str | None = None,
    detail: str = "",
) -> None:
    """Append an immutable audit record containing metadata only (never content)."""
    db.append_audit(
        action=action,
        item_id=item_id,
        sha256=sha256,
        verdict=verdict,
        detail=detail[:255],
    )


def get_recent_audit(db: QuarantineDB, limit: int = 50) -> list[dict[str, Any]]:
    """Return recent audit log rows newest-first."""
    clamped = max(1, min(limit, 500))
    return db.list_audit(limit=clamped)
