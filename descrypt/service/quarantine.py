"""Inert quarantine storage, strict ID validation, atomic writes, and secure delete."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any

from descrypt.analysis.indicators import defang_value
from descrypt.service.audit import log_audit_event
from descrypt.service.config import ServiceConfig
from descrypt.service.db import QuarantineDB, utc_now_iso

ITEM_ID_RE = re.compile(r"^[0-9a-f]{32}-[0-9a-f]{8}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


class ItemState(str, Enum):
    RECEIVED = "RECEIVED"
    SCANNING = "SCANNING"
    SCANNED = "SCANNED"
    RELEASED = "RELEASED"
    DELETED = "DELETED"
    ERROR = "ERROR"


def validate_item_id(item_id: str) -> str:
    """Strictly validate item IDs before any filesystem operation."""
    if not isinstance(item_id, str) or not ITEM_ID_RE.fullmatch(item_id):
        raise ValueError("Invalid quarantine item ID format.")
    return item_id


def sanitize_display_text(value: str | None, max_len: int = 255) -> str:
    """Strip control characters and truncate untrusted metadata strings."""
    if not value:
        return ""
    cleaned = _CONTROL_CHARS_RE.sub("", value).strip()
    return cleaned[:max_len]


def sanitize_filename(value: str | None) -> str:
    """Produce a safe display/attachment filename without path traversal segments."""
    if not value:
        return "quarantined_file.bin"
    cleaned = sanitize_display_text(value, max_len=255)
    # Strip any directory components across Windows and POSIX separators
    base = cleaned.replace("\\", "/").split("/")[-1].strip()
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if not base or base in {".", ".."}:
        return "quarantined_file.bin"
    return base[:180]


def sanitize_source_url(value: str | None) -> str:
    """Sanitize and defang untrusted source URL metadata for safe storage/display."""
    cleaned = sanitize_display_text(value, max_len=255)
    if not cleaned:
        return ""
    if cleaned.lower().startswith(("http://", "https://")):
        return defang_value("url", cleaned)
    return cleaned


class QuarantineStore:
    """Manages inert `<id>.blob` files inside the locked quarantine directory."""

    def __init__(self, config: ServiceConfig, db: QuarantineDB) -> None:
        self.config = config
        self.db = db
        self.config.ensure_directories()

    def blob_path(self, item_id: str) -> Path:
        """Resolve `<quarantine_dir>/<id>.blob` strictly after ID & containment checks."""
        valid_id = validate_item_id(item_id)
        qdir = self.config.quarantine_dir.resolve()
        target = (qdir / f"{valid_id}.blob").resolve()
        if target.parent != qdir:
            raise ValueError("Resolved blob path escapes quarantine directory.")
        return target

    def store(self, data: bytes, meta: dict[str, Any] | None = None) -> str:
        """Atomically write bytes to `<id>.blob` (mode 0600) and record SQLite metadata."""
        meta = meta or {}
        sha256 = hashlib.sha256(data).hexdigest()
        item_id = f"{sha256[:32]}-{secrets.token_hex(4)}"
        target = self.blob_path(item_id)
        tmp_path = self.config.quarantine_dir.resolve() / f".{item_id}.{secrets.token_hex(3)}.tmp"

        try:
            with tmp_path.open("wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            if os.name != "nt":
                os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, target)
            if os.name != "nt":
                os.chmod(target, 0o600)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

        now = datetime.now(timezone.utc)
        expires = now + timedelta(days=self.config.retention_days)
        self.db.insert_item(
            {
                "item_id": item_id,
                "sha256": sha256,
                "size_bytes": len(data),
                "state": ItemState.RECEIVED.value,
                "verdict": None,
                "score": None,
                "original_filename": sanitize_filename(meta.get("original_filename")),
                "source_url": sanitize_source_url(meta.get("source_url")),
                "referrer": sanitize_source_url(meta.get("referrer")),
                "content_type": sanitize_display_text(meta.get("content_type"), max_len=120),
                "created_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )
        log_audit_event(
            self.db,
            action="RECEIVE",
            item_id=item_id,
            sha256=sha256,
            detail=f"Quarantined {len(data)} bytes as {item_id}.blob",
        )
        return item_id

    def read_blob(self, item_id: str) -> bytes:
        """Read quarantined bytes for release or scanning."""
        path = self.blob_path(item_id)
        if not path.exists():
            raise FileNotFoundError("Quarantined blob not found.")
        return path.read_bytes()

    def secure_delete(self, item_id: str, reason: str = "User delete") -> bool:
        """Best-effort overwrite with zeros, fsync, unlink, and mark row DELETED.

        Note: single-pass zero overwrite is best-effort only on SSDs (wear leveling)
        and copy-on-write / journaling filesystems. Metadata and audit log entries
        are intentionally retained for traceability.
        """
        valid_id = validate_item_id(item_id)
        row = self.db.get_item(valid_id)
        if row is None:
            return False

        path = self.blob_path(valid_id)
        if path.exists():
            size = path.stat().st_size
            with path.open("r+b") as handle:
                if size > 0:
                    remaining = size
                    zero_chunk = b"\x00" * min(size, 65536)
                    while remaining > 0:
                        step = min(remaining, len(zero_chunk))
                        handle.write(zero_chunk[:step])
                        remaining -= step
                handle.flush()
                os.fsync(handle.fileno())
            path.unlink()

        self.db.update_item(
            valid_id,
            state=ItemState.DELETED.value,
            deleted_at=utc_now_iso(),
        )
        log_audit_event(
            self.db,
            action="DELETE",
            item_id=valid_id,
            sha256=row["sha256"],
            verdict=row.get("verdict"),
            detail=reason,
        )
        return True

    def purge_expired(self) -> list[str]:
        """Securely delete all non-deleted items whose retention timestamp has passed."""
        now_iso = utc_now_iso()
        expired = self.db.list_expired_active_items(now_iso)
        purged: list[str] = []
        for row in expired:
            item_id = row["item_id"]
            if self.secure_delete(item_id, reason="Retention expired purge"):
                purged.append(item_id)
        if purged:
            log_audit_event(
                self.db,
                action="PURGE",
                detail=f"Purged {len(purged)} expired quarantine item(s).",
            )
        return purged

    def disk_usage_bytes(self) -> int:
        """Return total byte size of .blob files currently in quarantine."""
        qdir = self.config.quarantine_dir
        if not qdir.exists():
            return 0
        return sum(p.stat().st_size for p in qdir.glob("*.blob") if p.is_file())
