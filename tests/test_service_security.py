"""Security tests for M7 localhost service: auth, Host/Origin DNS rebinding, 413, 429, docs."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from descrypt.service.config import ServiceConfig
from descrypt.service.main import create_app


def _make_client(tmp_path: Path, **cfg_overrides) -> tuple[TestClient, str]:
    cfg = ServiceConfig(data_dir=tmp_path, **cfg_overrides)
    app = create_app(cfg)
    token = cfg.token_path.read_text(encoding="utf-8").strip()
    return TestClient(app, base_url="http://127.0.0.1:8765"), token


def test_refuses_unsafe_0_0_0_0_bind_without_override(tmp_path: Path) -> None:
    cfg = ServiceConfig(host="0.0.0.0", data_dir=tmp_path, allow_unsafe_bind=False)
    with pytest.raises(ValueError):
        cfg.validate_bind_host()


def test_auth_host_origin_docs_and_security_headers(tmp_path: Path) -> None:
    client, token = _make_client(
        tmp_path,
        allowed_origins=("chrome-extension://abcdefghijklmnop",),
    )
    with client:
        # Health endpoint requires no auth and exposes only status/version
        h = client.get("/health")
        assert h.status_code == 200
        assert set(h.json().keys()) == {"status", "version"}
        assert h.headers["x-content-type-options"] == "nosniff"
        assert h.headers["cache-control"] == "no-store"

        # Interactive docs disabled by default
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404

        # Missing / wrong bearer token -> 401
        assert client.get("/v1/items").status_code == 401
        assert (
            client.get("/v1/items", headers={"Authorization": "Bearer wrong"}).status_code
            == 401
        )

        # Wrong Host header -> 403 (DNS rebinding protection)
        bad_host = client.get(
            "/v1/items",
            headers={"Authorization": f"Bearer {token}", "Host": "evil.example.com:8765"},
        )
        assert bad_host.status_code == 403

        # Disallowed Origin -> 403; allowed Origin -> 200
        bad_orig = client.get(
            "/v1/items",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "https://evil.example.com",
            },
        )
        assert bad_orig.status_code == 403

        ok_orig = client.get(
            "/v1/items",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "chrome-extension://abcdefghijklmnop",
            },
        )
        assert ok_orig.status_code == 200
        assert (
            ok_orig.headers["access-control-allow-origin"]
            == "chrome-extension://abcdefghijklmnop"
        )


def test_oversize_upload_413_and_rate_limit_429_and_clean_errors(tmp_path: Path) -> None:
    client, token = _make_client(
        tmp_path,
        max_upload_bytes=128,
        rate_limit_per_min=2,
    )
    headers = {"Authorization": f"Bearer {token}"}
    with client:
        # Oversized upload -> 413
        big_res = client.post(
            "/v1/scan",
            headers=headers,
            files={"file": ("big.js", b"A" * 300, "application/javascript")},
        )
        assert big_res.status_code == 413

        # Error response must not contain local filesystem paths or tracebacks
        bad_id = client.get("/v1/items/not-a-valid-id", headers=headers)
        assert bad_id.status_code == 400
        assert str(tmp_path) not in bad_id.text
        assert "Traceback" not in bad_id.text

        # Rate limit (2 per min) -> 3rd scan returns 429
        small = b'console.log("hi");'
        assert client.post("/v1/scan", headers=headers, files={"file": ("a.js", small)}).status_code == 200
        assert client.post("/v1/scan", headers=headers, files={"file": ("b.js", small)}).status_code == 200
        limited = client.post("/v1/scan", headers=headers, files={"file": ("c.js", small)})
        assert limited.status_code == 429
