"""Unit tests for inert quarantine storage, path safety, secure delete, and purge."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from descrypt.service.config import ServiceConfig
from descrypt.service.db import QuarantineDB
from descrypt.service.quarantine import ItemState, QuarantineStore, validate_item_id


def test_quarantine_inert_storage_permissions_and_atomic_write(tmp_path: Path) -> None:
    cfg = ServiceConfig(data_dir=tmp_path)
    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    try:
        item_id = store.store(
            b'console.log("http://example.com/demo");',
            meta={"original_filename": "../../evil/payload.ps1.exe", "source_url": "http://example.com/a"},
        )
        blob = store.blob_path(item_id)
        assert blob.exists()
        assert blob.name == f"{item_id}.blob"
        assert "payload.ps1" not in blob.name
        assert list(cfg.quarantine_dir.glob("*.tmp")) == []

        if os.name != "nt":
            mode = stat.S_IMODE(blob.stat().st_mode)
            assert mode == 0o600

        row = db.get_item(item_id)
        assert row is not None
        assert row["source_url"] == "hxxp://example[.]com/a"
        assert ".." not in row["original_filename"]
    finally:
        db.close()


@pytest.mark.parametrize(
    "bad_id",
    [
        "../etc/passwd",
        "..\\..\\Windows\\System32\\cmd.exe",
        "/etc/shadow",
        "0" * 32 + "-12345678\x00",
        "０" * 32 + "-12345678",  # fullwidth unicode digit lookalike
        "short-id",
    ],
)
def test_quarantine_rejects_path_traversal_and_bad_ids(tmp_path: Path, bad_id: str) -> None:
    cfg = ServiceConfig(data_dir=tmp_path)
    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    try:
        with pytest.raises(ValueError):
            validate_item_id(bad_id)
        with pytest.raises(ValueError):
            store.blob_path(bad_id)
    finally:
        db.close()


def test_secure_delete_and_purge_expired_only(tmp_path: Path) -> None:
    cfg = ServiceConfig(data_dir=tmp_path, retention_days=7)
    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    try:
        old_id = store.store(b"old payload", meta={"original_filename": "old.js"})
        fresh_id = store.store(b"fresh payload", meta={"original_filename": "fresh.js"})

        # Force old_id expiration timestamp into the past
        with db._lock:
            db._conn.execute(
                "UPDATE items SET expires_at = '2020-01-01T00:00:00Z' WHERE item_id = ?",
                (old_id,),
            )
            db._conn.commit()

        purged = store.purge_expired()
        assert purged == [old_id]
        assert not store.blob_path(old_id).exists()
        assert store.blob_path(fresh_id).exists()

        old_row = db.get_item(old_id)
        assert old_row is not None
        assert old_row["state"] == ItemState.DELETED.value
        assert old_row["deleted_at"] is not None
    finally:
        db.close()
