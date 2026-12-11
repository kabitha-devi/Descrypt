"""FastAPI local quarantine & scan service (Milestone 7)."""

from __future__ import annotations

import argparse
import json
import logging
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import JSONResponse

from descrypt.service.audit import get_recent_audit, log_audit_event
from descrypt.service.config import SERVICE_VERSION, ServiceConfig
from descrypt.service.db import QuarantineDB
from descrypt.service.quarantine import ItemState, QuarantineStore, sanitize_filename, validate_item_id
from descrypt.service.schemas import (
    AuditListResponse,
    DeleteResponse,
    HealthResponse,
    ItemListResponse,
    ItemSummary,
    PurgeResponse,
    ReleaseRequest,
    ScanResponse,
    TriageInfo,
)
from descrypt.service.security import (
    RateLimiter,
    ensure_token,
    is_allowed_host,
    is_allowed_origin,
    require_bearer_token,
)
from descrypt.service.triage import triage_bytes
from descrypt.service.worker import WorkerBusyError, WorkerPool

logger = logging.getLogger("descrypt.service")
_STREAM_CHUNK_BYTES = 64 * 1024


def _row_to_item_summary(row: dict[str, Any]) -> ItemSummary:
    return ItemSummary(
        item_id=row["item_id"],
        sha256=row["sha256"],
        size_bytes=row["size_bytes"],
        state=row["state"],
        verdict=row.get("verdict"),
        score=row.get("score"),
        original_filename=row["original_filename"],
        source_url=row["source_url"],
        referrer=row["referrer"],
        content_type=row["content_type"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        expires_at=row["expires_at"],
        deleted_at=row.get("deleted_at"),
        untrusted_metadata=True,
    )


async def _read_upload_bounded(upload: UploadFile, max_bytes: int) -> bytes:
    """Stream uploaded file chunks up to max_bytes, raising HTTP 413 early if oversized."""
    buf = bytearray()
    while True:
        chunk = await upload.read(_STREAM_CHUNK_BYTES)
        if not chunk:
            break
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Upload exceeds maximum allowed size of {max_bytes} bytes.",
            )
        buf.extend(chunk)
    return bytes(buf)


def create_app(config: ServiceConfig | None = None) -> FastAPI:
    """Build and configure the locked-down localhost FastAPI application."""
    cfg = config or ServiceConfig()
    cfg.validate_bind_host()
    cfg.ensure_directories()

    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    token = ensure_token(cfg.token_path)
    worker_pool = WorkerPool(cfg)
    limiter = RateLimiter(cfg.rate_limit_per_min)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        store.purge_expired()
        try:
            yield
        finally:
            db.close()

    app = FastAPI(
        title="DeScrypt Local Service",
        version=SERVICE_VERSION,
        docs_url="/docs" if cfg.debug_docs else None,
        redoc_url="/redoc" if cfg.debug_docs else None,
        openapi_url="/openapi.json" if cfg.debug_docs else None,
        lifespan=lifespan,
    )
    app.state.config = cfg
    app.state.db = db
    app.state.store = store
    app.state.token = token
    app.state.worker_pool = worker_pool
    app.state.rate_limiter = limiter

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host_header = request.headers.get("host")
        if not is_allowed_host(host_header, cfg):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Disallowed Host header."},
                headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
            )

        origin_header = request.headers.get("origin")
        if not is_allowed_origin(origin_header, cfg):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Disallowed Origin header."},
                headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
            )

        # Reject oversized Content-Length early before multipart parsing buffers the body
        content_len_raw = request.headers.get("content-length")
        if content_len_raw and request.url.path == "/v1/scan":
            try:
                if int(content_len_raw) > cfg.max_upload_bytes + 65536:
                    return JSONResponse(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        content={"detail": "Request payload exceeds upload size limit."},
                        headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"},
                    )
            except ValueError:
                pass

        if request.method == "OPTIONS" and origin_header and is_allowed_origin(origin_header, cfg):
            return Response(
                status_code=204,
                headers={
                    "Access-Control-Allow-Origin": origin_header,
                    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Vary": "Origin",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                },
            )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        if origin_header and is_allowed_origin(origin_header, cfg):
            response.headers["Access-Control-Allow-Origin"] = origin_header
            response.headers["Vary"] = "Origin"
        return response

    @app.exception_handler(Exception)
    async def safe_exception_handler(_request: Request, exc: Exception):
        logger.exception("Unhandled service exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal service error."},
        )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(status="ok", version=SERVICE_VERSION)

    @app.post(
        "/v1/scan",
        response_model=ScanResponse,
        dependencies=[Depends(require_bearer_token)],
    )
    async def scan_file(
        file: UploadFile = File(...),
        source_url: str = Form(default=""),
        original_filename: str = Form(default=""),
        referrer: str = Form(default=""),
        content_type: str = Form(default=""),
    ) -> ScanResponse:
        raw_bytes = await _read_upload_bounded(file, cfg.max_upload_bytes)
        if not limiter.allow():
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; slow down scan requests.",
            )
        claimed_name = original_filename or (file.filename or "")
        item_id = store.store(
            raw_bytes,
            meta={
                "original_filename": claimed_name,
                "source_url": source_url,
                "referrer": referrer,
                "content_type": content_type or (file.content_type or ""),
            },
        )

        triage = triage_bytes(raw_bytes, original_filename=claimed_name)
        db.update_item(item_id, state=ItemState.SCANNING.value, triage=triage.to_dict())

        try:
            report_dict = worker_pool.scan_item(item_id, triage)
        except WorkerBusyError:
            db.update_item(item_id, state=ItemState.ERROR.value)
            log_audit_event(
                db,
                action="ERROR",
                item_id=item_id,
                sha256=triage.sha256,
                detail="Worker pool busy (503)",
            )
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Scan workers busy; retry shortly.",
                headers={"Retry-After": "2"},
            )

        verdict = report_dict["verdict"]
        score = int(report_dict["score"])
        db.update_item(
            item_id,
            state=ItemState.SCANNED.value,
            verdict=verdict,
            score=score,
            report=report_dict,
        )
        log_audit_event(
            db,
            action="SCAN",
            item_id=item_id,
            sha256=triage.sha256,
            verdict=verdict,
            detail=f"Scanned {triage.size_bytes} bytes -> {verdict} ({score}/100)",
        )
        logger.info(
            "Scanned item_id=%s sha256=%s size=%d verdict=%s",
            item_id,
            triage.sha256,
            triage.size_bytes,
            verdict,
        )

        return ScanResponse(
            item_id=item_id,
            verdict=verdict,
            score=score,
            headline=report_dict["headline"],
            reasons=report_dict["reasons"],
            what_to_do=report_dict["what_to_do"],
            techniques=report_dict["techniques"],
            indicators=report_dict["indicators"],
            chain_summary=report_dict["chain_summary"],
            triage=TriageInfo(**triage.to_dict()),
            stop_reason=report_dict["stop_reason"],
        )

    @app.get(
        "/v1/items",
        response_model=ItemListResponse,
        dependencies=[Depends(require_bearer_token)],
    )
    def list_items(
        state: str | None = Query(default=None),
        verdict: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
    ) -> ItemListResponse:
        rows, total = db.list_items(state=state, verdict=verdict, limit=limit, offset=offset)
        return ItemListResponse(
            items=[_row_to_item_summary(r) for r in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    @app.get(
        "/v1/items/{item_id}",
        response_model=ItemSummary,
        dependencies=[Depends(require_bearer_token)],
    )
    def get_item(item_id: str) -> ItemSummary:
        try:
            valid_id = validate_item_id(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid item ID.")
        row = db.get_item(valid_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Item not found.")
        return _row_to_item_summary(row)

    @app.get(
        "/v1/items/{item_id}/report",
        dependencies=[Depends(require_bearer_token)],
    )
    def get_item_report(item_id: str) -> dict[str, Any]:
        try:
            valid_id = validate_item_id(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid item ID.")
        row = db.get_item(valid_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Item not found.")
        if not row.get("report_json"):
            raise HTTPException(status_code=404, detail="Report not available yet.")
        return {
            "item_id": valid_id,
            "triage": json.loads(row["triage_json"]) if row.get("triage_json") else None,
            "report": json.loads(row["report_json"]),
        }

    @app.post(
        "/v1/items/{item_id}/release",
        dependencies=[Depends(require_bearer_token)],
    )
    def release_item(item_id: str, body: ReleaseRequest) -> Response:
        try:
            valid_id = validate_item_id(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid item ID.")

        row = db.get_item(valid_id)
        if row is None:
            raise HTTPException(status_code=404, detail="Item not found.")
        if row["state"] == ItemState.DELETED.value:
            raise HTTPException(status_code=410, detail="Quarantined bytes were deleted.")

        verdict = row.get("verdict") or "COULD_NOT_SCAN"
        if verdict in {"SAFE", "SUSPICIOUS"}:
            if not body.confirm and body.confirm_phrase != "RELEASE ANYWAY":
                raise HTTPException(
                    status_code=400,
                    detail="Release requires confirm=true for SAFE/SUSPICIOUS items.",
                )
        else:
            if body.confirm_phrase != "RELEASE ANYWAY":
                raise HTTPException(
                    status_code=400,
                    detail='Releasing FLAGGED or COULD_NOT_SCAN items requires confirm_phrase="RELEASE ANYWAY".',
                )

        try:
            raw_bytes = store.read_blob(valid_id)
        except FileNotFoundError:
            raise HTTPException(status_code=404, detail="Quarantine blob not found.")

        db.update_item(valid_id, state=ItemState.RELEASED.value)
        log_audit_event(
            db,
            action="RELEASE",
            item_id=valid_id,
            sha256=row["sha256"],
            verdict=verdict,
            detail=f"Released {row['size_bytes']} bytes via confirmed API call",
        )
        safe_name = sanitize_filename(row["original_filename"])
        return Response(
            content=raw_bytes,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}"',
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.delete(
        "/v1/items/{item_id}",
        response_model=DeleteResponse,
        dependencies=[Depends(require_bearer_token)],
    )
    def delete_item(item_id: str) -> DeleteResponse:
        try:
            valid_id = validate_item_id(item_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid item ID.")
        deleted = store.secure_delete(valid_id, reason="API delete request")
        if not deleted:
            raise HTTPException(status_code=404, detail="Item not found.")
        return DeleteResponse(item_id=valid_id, state=ItemState.DELETED.value, deleted=True)

    @app.post(
        "/v1/purge",
        response_model=PurgeResponse,
        dependencies=[Depends(require_bearer_token)],
    )
    def purge_items() -> PurgeResponse:
        purged_ids = store.purge_expired()
        return PurgeResponse(purged_count=len(purged_ids), purged_ids=purged_ids)

    @app.get(
        "/v1/audit",
        response_model=AuditListResponse,
        dependencies=[Depends(require_bearer_token)],
    )
    def list_audit(limit: int = Query(default=50, ge=1, le=500)) -> AuditListResponse:
        return AuditListResponse(entries=get_recent_audit(db, limit=limit))

    return app


def run_self_test() -> int:
    """Start the FastAPI app in-process in a temp dir, scan a harmless script, and verify."""
    import tempfile
    from fastapi.testclient import TestClient

    with tempfile.TemporaryDirectory(prefix="descrypt_selftest_") as tmp:
        cfg = ServiceConfig(host="127.0.0.1", port=8765, data_dir=Path(tmp))
        app = create_app(cfg)
        token = cfg.token_path.read_text(encoding="utf-8").strip()
        headers = {"Authorization": f"Bearer {token}"}

        with TestClient(app, base_url="http://127.0.0.1:8765") as client:
            h_res = client.get("/health")
            if h_res.status_code != 200 or h_res.json().get("status") != "ok":
                print("FAIL: /health check failed")
                return 1

            sample = b'console.log("DeScrypt self-test from http://example.com/ok");'
            scan_res = client.post(
                "/v1/scan",
                headers=headers,
                files={"file": ("selftest.js", sample, "application/javascript")},
                data={"source_url": "http://example.com/selftest.js"},
            )
            if scan_res.status_code != 200:
                print(f"FAIL: /v1/scan returned {scan_res.status_code}")
                return 1
            body = scan_res.json()
            item_id = body["item_id"]
            del_res = client.delete(f"/v1/items/{item_id}", headers=headers)
            if del_res.status_code != 200:
                print("FAIL: DELETE cleanup failed")
                return 1

        print(f"PASS: self-test scanned item {item_id} -> verdict={body['verdict']} ({body['score']}/100)")
        return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the DeScrypt local FastAPI service.")
    parser.add_argument("--host", default=None, help="Bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: 8765).")
    parser.add_argument(
        "--i-know-this-is-unsafe",
        action="store_true",
        help="Explicitly allow non-loopback host binding such as 0.0.0.0.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run an in-process scan self-test and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return run_self_test()

    cfg = ServiceConfig()
    if args.host is not None:
        cfg.host = args.host
    if args.port is not None:
        cfg.port = args.port
    cfg.allow_unsafe_bind = bool(args.i_know_this_is_unsafe)
    cfg.validate_bind_host()

    app = create_app(cfg)
    uvicorn.run(app, host=cfg.host, port=cfg.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
