"""Long-polling SQS worker executing asynchronous DLP scans on uploaded shares."""

from __future__ import annotations

import logging
import os
import signal
from typing import Any, Protocol

from .engine import scan_bytes
from .storage import AWSStorage, parse_job_body

logger = logging.getLogger("vaultgate.scanner")


class StorageProtocol(Protocol):
    def receive_jobs(self, max_messages: int = 5, wait_seconds: int = 10) -> list[dict[str, Any]]: ...
    def delete_job(self, receipt_handle: str) -> None: ...
    def get_share(self, share_id: str) -> dict[str, Any] | None: ...
    def download_object(self, s3_key: str, max_bytes: int) -> bytes: ...
    def update_scan_result(
        self, share_id: str, new_status: str, dlp_summary: dict[str, Any]
    ) -> None: ...
    def append_audit_event(
        self, share_id: str, event_type: str, outcome: str, details: str
    ) -> None: ...


def process_job(
    storage: StorageProtocol,
    job_body: str,
    max_scan_bytes: int = 10 * 1024 * 1024,
) -> str:
    """Process a single scan job idempotently and return the resulting share status."""
    job = parse_job_body(job_body)
    share_id = job["share_id"]
    s3_key = job["s3_key"]

    share = storage.get_share(share_id)
    if share is None:
        logger.warning("Share %s not found; acknowledging stale job", share_id)
        return "MISSING"

    current_status = str(share.get("status", ""))
    # Idempotency guard: skip shares already scanned, revoked, or expired.
    if current_status in {"READY", "QUARANTINED", "REVOKED", "EXPIRED"}:
        logger.info("Share %s already in terminal/scanned state %s; skipping", share_id, current_status)
        return current_status

    payload = storage.download_object(s3_key, max_bytes=max_scan_bytes)
    result = scan_bytes(payload, max_bytes=max_scan_bytes)

    policy = share.get("policy") or {}
    dlp_action = str(policy.get("dlp_action", "block")).lower()

    if result.should_quarantine and dlp_action == "block":
        new_status = "QUARANTINED"
        event_type = "SCAN_QUARANTINED"
        outcome = "BLOCKED"
    else:
        new_status = "READY"
        event_type = "SCAN_COMPLETED"
        outcome = "WARN" if result.should_quarantine else "CLEAN"

    storage.update_scan_result(share_id, new_status, result.to_dict())
    details = (
        f"severity={result.highest_severity} findings={result.total_findings} "
        f"binary_skipped={result.binary_skipped}"
    )
    storage.append_audit_event(share_id, event_type, outcome, details)
    logger.info("Scanned share %s -> %s (%s)", share_id, new_status, details)
    return new_status


def run_forever(storage: StorageProtocol, max_scan_bytes: int) -> None:
    running = True

    def _stop(signum: int, _frame: Any) -> None:
        nonlocal running
        logger.info("Received signal %s; shutting down scanner worker", signum)
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    logger.info("VaultGate DLP scanner worker started (max_scan_bytes=%d)", max_scan_bytes)
    while running:
        try:
            messages = storage.receive_jobs(max_messages=5, wait_seconds=10)
        except Exception:
            logger.exception("Failed receiving messages from SQS")
            continue

        for msg in messages:
            receipt = msg["ReceiptHandle"]
            try:
                process_job(storage, msg["Body"], max_scan_bytes=max_scan_bytes)
                storage.delete_job(receipt)
            except Exception:
                # Leave message unacknowledged so SQS retries and routes to DLQ after maxReceiveCount.
                logger.exception("Failed processing scan job messageId=%s", msg.get("MessageId"))


def main() -> None:
    level = os.getenv("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=level,
        format="%(asctime)s level=%(levelname)s logger=%(name)s msg=%(message)s",
    )
    max_scan_bytes = int(os.getenv("MAX_SCAN_BYTES", str(10 * 1024 * 1024)))
    storage = AWSStorage.from_env()
    run_forever(storage, max_scan_bytes=max_scan_bytes)


if __name__ == "__main__":
    main()
