"""Cooperative total-run budget tracker for time, decoded bytes, and depth."""

from __future__ import annotations

import time

from descrypt.orchestrator.models import OrchestratorConfig, StopReason


class BudgetExceeded(Exception):
    """Internal control-flow signal raised on cooperative budget exhaustion."""

    def __init__(self, reason: StopReason, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


class BudgetTracker:
    """Tracks elapsed time, cumulative decoded bytes, and layer depth."""

    def __init__(self, config: OrchestratorConfig) -> None:
        self.config = config
        self.start_time = time.monotonic()
        self.bytes_processed = 0

    def elapsed_ms(self) -> float:
        return (time.monotonic() - self.start_time) * 1000.0

    def check_time(self) -> None:
        if (time.monotonic() - self.start_time) >= self.config.max_time_sec:
            raise BudgetExceeded(
                StopReason.TIME_BUDGET,
                f"Total orchestrator time budget ({self.config.max_time_sec:.2f}s) exceeded.",
            )

    def check_depth(self, depth: int) -> None:
        if depth >= self.config.max_depth:
            raise BudgetExceeded(
                StopReason.DEPTH_LIMIT,
                f"Maximum layer depth ({self.config.max_depth}) reached.",
            )

    def record_bytes(self, byte_count: int) -> None:
        self.bytes_processed += max(0, byte_count)
        if self.bytes_processed > self.config.max_total_bytes:
            raise BudgetExceeded(
                StopReason.BYTE_BUDGET,
                f"Total decoded byte budget ({self.config.max_total_bytes} bytes) exceeded.",
            )

    def check(self, depth: int = 0) -> None:
        """Verify time and depth limits cooperatively (no threads or signals)."""
        self.check_time()
        self.check_depth(depth)
