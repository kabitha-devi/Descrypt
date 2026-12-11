"""Pydantic request and response schemas for the Milestone 7 local API."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    status: str
    version: str


class TriageInfo(BaseModel):
    sha256: str
    size_bytes: int
    detected_magic: str
    claimed_extension: str
    is_script_candidate: bool
    dangerous_extension: bool
    double_extension: bool
    extension_mismatch: bool
    archive: bool
    flags: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    item_id: str
    verdict: str
    score: int
    headline: str
    reasons: list[dict[str, Any]]
    what_to_do: str
    techniques: list[dict[str, Any]]
    indicators: list[dict[str, Any]]
    chain_summary: list[dict[str, Any]]
    triage: TriageInfo
    stop_reason: str


class ItemSummary(BaseModel):
    item_id: str
    sha256: str
    size_bytes: int
    state: str
    verdict: str | None
    score: int | None
    original_filename: str
    source_url: str
    referrer: str
    content_type: str
    created_at: str
    updated_at: str
    expires_at: str
    deleted_at: str | None = None
    untrusted_metadata: bool = True


class ItemListResponse(BaseModel):
    items: list[ItemSummary]
    total: int
    limit: int
    offset: int


class ReleaseRequest(BaseModel):
    confirm: bool = False
    confirm_phrase: str = ""


class DeleteResponse(BaseModel):
    item_id: str
    state: str
    deleted: bool


class PurgeResponse(BaseModel):
    purged_count: int
    purged_ids: list[str]


class AuditEntry(BaseModel):
    id: int
    timestamp: str
    action: str
    item_id: str | None
    sha256: str | None
    verdict: str | None
    detail: str


class AuditListResponse(BaseModel):
    entries: list[AuditEntry]
