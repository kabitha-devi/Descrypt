"""Non-script file triage: magic byte sniffing, extension flags, and archive checks."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from descrypt.detect import detect_language

DANGEROUS_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".scr",
        ".dll",
        ".msi",
        ".bat",
        ".cmd",
        ".com",
        ".vbs",
        ".vbe",
        ".js",
        ".jse",
        ".wsf",
        ".hta",
        ".ps1",
        ".psm1",
        ".lnk",
        ".iso",
        ".img",
        ".jar",
        ".reg",
    }
)
ARCHIVE_EXTENSIONS: frozenset[str] = frozenset(
    {".zip", ".rar", ".7z", ".gz", ".tgz", ".tar"}
)
SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".js", ".ps1", ".psm1"})
TEXT_EXTENSIONS: frozenset[str] = frozenset({".js", ".ps1", ".psm1", ".txt", ""})


@dataclass
class TriageResult:
    """Static triage metadata and risk flags for an uploaded file."""

    sha256: str
    size_bytes: int
    detected_magic: str
    claimed_extension: str
    is_script_candidate: bool
    dangerous_extension: bool
    double_extension: bool
    extension_mismatch: bool
    archive: bool
    flags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "detected_magic": self.detected_magic,
            "claimed_extension": self.claimed_extension,
            "is_script_candidate": self.is_script_candidate,
            "dangerous_extension": self.dangerous_extension,
            "double_extension": self.double_extension,
            "extension_mismatch": self.extension_mismatch,
            "archive": self.archive,
            "flags": list(self.flags),
            "notes": list(self.notes),
        }


def detect_magic_type(data: bytes) -> str:
    """Identify coarse file container/type strictly from magic bytes."""
    if not data:
        return "empty"
    if data[:2] == b"MZ":
        return "pe_mz"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}:
        return "zip_pk"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole2"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:6] == b"Rar!\x1a\x07":
        return "rar"
    if data[:6] == b"\x37\x7a\xbc\xaf\x27\x1c":
        return "7z"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"

    # Check if payload is predominantly text
    sample = data[:4096]
    if b"\x00" in sample:
        return "binary"
    non_text = sum(
        1 for b in sample if (b < 32 and b not in (9, 10, 13)) or b > 126
    )
    if (non_text / max(len(sample), 1)) > 0.15:
        return "binary"
    return "text"


def _has_double_extension(filename: str) -> bool:
    name = Path(filename.replace("\\", "/").split("/")[-1]).name
    parts = [p for p in name.split(".") if p]
    if len(parts) < 3:
        return False
    final_ext = "." + parts[-1].lower()
    return final_ext in DANGEROUS_EXTENSIONS


def _check_extension_mismatch(claimed_ext: str, detected_magic: str) -> bool:
    if not claimed_ext:
        return False
    if claimed_ext == ".pdf" and detected_magic != "pdf":
        return True
    if claimed_ext in {".js", ".ps1", ".psm1", ".txt", ".vbs"} and detected_magic in {
        "pe_mz",
        "elf",
        "zip_pk",
        "pdf",
        "ole2",
        "rar",
        "7z",
    }:
        return True
    if claimed_ext in {".zip", ".jar"} and detected_magic in {"pe_mz", "elf", "pdf"}:
        return True
    if claimed_ext in {".exe", ".dll", ".scr"} and detected_magic not in {"pe_mz", "binary"}:
        return True
    return False


def triage_bytes(data: bytes, original_filename: str | None = None) -> TriageResult:
    """Inspect magic bytes and claimed extension without executing anything."""
    sha256 = hashlib.sha256(data).hexdigest()
    size_bytes = len(data)
    detected_magic = detect_magic_type(data)

    clean_name = (original_filename or "").replace("\\", "/").split("/")[-1]
    claimed_ext = Path(clean_name).suffix.lower() if clean_name else ""

    dangerous_ext = claimed_ext in DANGEROUS_EXTENSIONS
    double_ext = _has_double_extension(clean_name) if clean_name else False
    ext_mismatch = _check_extension_mismatch(claimed_ext, detected_magic)
    is_archive = (
        detected_magic in {"zip_pk", "rar", "7z", "tar", "gzip"}
        or claimed_ext in ARCHIVE_EXTENSIONS
    )

    flags: list[str] = []
    notes: list[str] = []
    if dangerous_ext:
        flags.append("dangerous_extension")
        notes.append(f"Claimed extension '{claimed_ext}' can execute or trigger scripting.")
    if double_ext:
        flags.append("double_extension")
        notes.append("SUSPICIOUS-LOOKING FILE TYPE: filename uses a deceptive double extension.")
    if ext_mismatch:
        flags.append("extension_mismatch")
        notes.append(
            f"SUSPICIOUS-LOOKING FILE TYPE: file extension '{claimed_ext}' mismatches detected '{detected_magic}' content."
        )
    if is_archive:
        flags.append("archive")
        notes.append("archive contents not scanned")

    # Determine if file should be analyzed by the JS/PowerShell pipeline
    is_script = False
    if detected_magic == "text" and not is_archive:
        if claimed_ext in SCRIPT_EXTENSIONS:
            is_script = True
        elif claimed_ext in TEXT_EXTENSIONS:
            lang = detect_language(data[:65536].decode("utf-8", errors="replace")).label
            if lang in {"javascript", "powershell", "mixed"}:
                is_script = True

    return TriageResult(
        sha256=sha256,
        size_bytes=size_bytes,
        detected_magic=detected_magic,
        claimed_extension=claimed_ext,
        is_script_candidate=is_script,
        dangerous_extension=dangerous_ext,
        double_extension=double_ext,
        extension_mismatch=ext_mismatch,
        archive=is_archive,
        flags=flags,
        notes=notes,
    )
