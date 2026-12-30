"""Unit tests for the SQS DLP scanner worker lifecycle and idempotency."""

from __future__ import annotations

import json
from typing import Any

from scanner.worker import process_job


class FakeStorage:
    def __init__(self, shares: dict[str, dict[str, Any]], objects: dict[str, bytes]) -> None:
        self.shares = shares
        self.objects = objects
        self.updates: list[tuple[str, str, dict[str, Any]]] = []
        self.audits: list[tuple[str, str, str, str]] = []

    def receive_jobs(self, max_messages: int = 5, wait_seconds: int = 10) -> list[dict[str, Any]]:
        return []

    def delete_job(self, receipt_handle: str) -> None:
        pass

    def get_share(self, share_id: str) -> dict[str, Any] | None:
        return self.shares.get(share_id)

    def download_object(self, s3_key: str, max_bytes: int) -> bytes:
        return self.objects[s3_key][:max_bytes]

    def update_scan_result(
        self, share_id: str, new_status: str, dlp_summary: dict[str, Any]
    ) -> None:
        self.updates.append((share_id, new_status, dlp_summary))
        self.shares[share_id]["status"] = new_status
        self.shares[share_id]["dlp_summary"] = dlp_summary

    def append_audit_event(
        self, share_id: str, event_type: str, outcome: str, details: str
    ) -> None:
        self.audits.append((share_id, event_type, outcome, details))


def test_worker_quarantines_high_severity_under_block_policy() -> None:
    fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
    storage = FakeStorage(
        shares={"sh_1": {"share_id": "sh_1", "status": "SCANNING", "policy": {"dlp_action": "block"}}},
        objects={"uploads/sh_1/prod.env": f"AWS_ACCESS_KEY_ID={fake_key}".encode()},
    )
    job = json.dumps({"share_id": "sh_1", "s3_key": "uploads/sh_1/prod.env"})

    status = process_job(storage, job)
    assert status == "QUARANTINED"
    assert storage.audits[0][1] == "SCAN_QUARANTINED"
    assert storage.audits[0][2] == "BLOCKED"
    assert fake_key not in json.dumps(storage.shares["sh_1"]["dlp_summary"])


def test_worker_allows_with_warning_under_warn_policy() -> None:
    fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
    storage = FakeStorage(
        shares={"sh_2": {"share_id": "sh_2", "status": "SCANNING", "policy": {"dlp_action": "warn"}}},
        objects={"uploads/sh_2/prod.env": f"AWS_ACCESS_KEY_ID={fake_key}".encode()},
    )
    job = json.dumps({"share_id": "sh_2", "s3_key": "uploads/sh_2/prod.env"})

    status = process_job(storage, job)
    assert status == "READY"
    assert storage.audits[0][1] == "SCAN_COMPLETED"
    assert storage.audits[0][2] == "WARN"


def test_worker_marks_clean_file_ready() -> None:
    storage = FakeStorage(
        shares={"sh_3": {"share_id": "sh_3", "status": "SCANNING", "policy": {"dlp_action": "block"}}},
        objects={"uploads/sh_3/notes.txt": b"Quarterly roadmap notes."},
    )
    job = json.dumps({"share_id": "sh_3", "s3_key": "uploads/sh_3/notes.txt"})

    status = process_job(storage, job)
    assert status == "READY"
    assert storage.audits[0][2] == "CLEAN"


def test_worker_is_idempotent_for_already_scanned_share() -> None:
    storage = FakeStorage(
        shares={"sh_4": {"share_id": "sh_4", "status": "READY", "policy": {"dlp_action": "block"}}},
        objects={},
    )
    job = json.dumps({"share_id": "sh_4", "s3_key": "uploads/sh_4/notes.txt"})

    status = process_job(storage, job)
    assert status == "READY"
    assert storage.updates == []
    assert storage.audits == []


def test_worker_handles_missing_share_gracefully() -> None:
    storage = FakeStorage(shares={}, objects={})
    job = json.dumps({"share_id": "missing", "s3_key": "uploads/missing/file.txt"})

    assert process_job(storage, job) == "MISSING"
    assert storage.updates == []
