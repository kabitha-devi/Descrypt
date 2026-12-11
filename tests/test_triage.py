"""Unit tests for Milestone 7 non-script triage flags and safety invariants."""

from __future__ import annotations

from pathlib import Path

from descrypt.service.config import ServiceConfig
from descrypt.service.db import QuarantineDB
from descrypt.service.quarantine import QuarantineStore
from descrypt.service.triage import triage_bytes
from descrypt.service.worker import WorkerPool


def test_triage_flags_positive_and_negative() -> None:
    # Dangerous extension + double extension + extension mismatch (fake PDF with PE magic)
    pe_bytes = b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64
    tri_fake_pdf = triage_bytes(pe_bytes, original_filename="invoice.pdf")
    assert tri_fake_pdf.detected_magic == "pe_mz"
    assert tri_fake_pdf.extension_mismatch is True
    assert tri_fake_pdf.is_script_candidate is False

    tri_double = triage_bytes(pe_bytes, original_filename="invoice.pdf.exe")
    assert tri_double.double_extension is True
    assert tri_double.dangerous_extension is True

    # Archive flagged and never extracted
    zip_bytes = b"PK\x03\x04\x14\x00\x00\x00" + b"\x00" * 40
    tri_zip = triage_bytes(zip_bytes, original_filename="bundle.zip")
    assert tri_zip.archive is True
    assert tri_zip.is_script_candidate is False
    assert any("not scanned" in n for n in tri_zip.notes)

    # Clean .js script passes as script candidate with no mismatch or archive
    js_bytes = b'console.log("Hello world");'
    tri_js = triage_bytes(js_bytes, original_filename="hello.js")
    assert tri_js.is_script_candidate is True
    assert tri_js.dangerous_extension is True
    assert tri_js.double_extension is False
    assert tri_js.extension_mismatch is False
    assert tri_js.archive is False


def test_non_script_files_never_get_safe_verdict(tmp_path: Path) -> None:
    cfg = ServiceConfig(data_dir=tmp_path)
    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    pool = WorkerPool(cfg)
    try:
        pe_bytes = b"MZ\x90\x00" + b"\x00" * 40
        item_id = store.store(pe_bytes, meta={"original_filename": "report.pdf"})
        tri = triage_bytes(pe_bytes, original_filename="report.pdf")
        rep = pool.scan_item(item_id, tri)
        assert rep["verdict"] == "COULD_NOT_SCAN"
        assert "SUSPICIOUS-LOOKING FILE TYPE" in rep["headline"]
    finally:
        db.close()
