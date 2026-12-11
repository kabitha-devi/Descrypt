"""Isolation tests for the spawned scan worker: no sockets, timeout kill, crash survival."""

from __future__ import annotations

import socket
from pathlib import Path

from descrypt.service.config import ServiceConfig
from descrypt.service.db import QuarantineDB
from descrypt.service.quarantine import QuarantineStore
from descrypt.service.triage import triage_bytes
from descrypt.service.worker import WorkerPool, disable_network_sockets


def test_disable_network_sockets_blocks_all_socket_apis() -> None:
    orig_socket = socket.socket
    orig_conn = socket.create_connection
    orig_gai = socket.getaddrinfo
    try:
        disable_network_sockets()
        for call in (
            lambda: socket.socket(),
            lambda: socket.create_connection(("127.0.0.1", 80), timeout=0.1),
            lambda: socket.getaddrinfo("example.com", 80),
        ):
            try:
                call()
                raised = False
            except RuntimeError:
                raised = True
            assert raised is True
    finally:
        socket.socket = orig_socket
        socket.create_connection = orig_conn
        socket.getaddrinfo = orig_gai


def test_spawned_worker_blocks_sockets_handles_timeout_and_crash(tmp_path: Path) -> None:
    cfg = ServiceConfig(data_dir=tmp_path, scan_timeout_sec=10.0)
    db = QuarantineDB(cfg.db_path)
    store = QuarantineStore(cfg, db)
    pool = WorkerPool(cfg)
    try:
        payload = b'console.log("Static ok http://example.com");'
        item_id = store.store(payload, meta={"original_filename": "demo.js"})
        triage = triage_bytes(payload, original_filename="demo.js")

        # 1. Socket call inside spawned child process raises -> COULD_NOT_SCAN
        sock_rep = pool.scan_item(item_id, triage, test_mode="test_socket")
        assert sock_rep["verdict"] == "COULD_NOT_SCAN"

        # 2. Hung worker killed at timeout -> COULD_NOT_SCAN
        cfg.scan_timeout_sec = 0.8
        hang_rep = pool.scan_item(item_id, triage, test_mode="hang")
        assert hang_rep["verdict"] == "COULD_NOT_SCAN"
        assert "did not finish safely" in hang_rep["headline"]

        # 3. Crashed worker (os._exit(1)) -> COULD_NOT_SCAN
        cfg.scan_timeout_sec = 10.0
        crash_rep = pool.scan_item(item_id, triage, test_mode="crash")
        assert crash_rep["verdict"] == "COULD_NOT_SCAN"

        # 4. Pool remains healthy after crash/timeout and completes normal scan
        ok_rep = pool.scan_item(item_id, triage, test_mode="normal")
        assert ok_rep["verdict"] == "SAFE"
    finally:
        db.close()
