"""AWS S3 / DynamoDB / SQS storage adapter (LocalStack-compatible via endpoint_url)."""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime
from typing import Any


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


class AWSStorage:
    def __init__(
        self,
        region: str,
        bucket: str,
        shares_table: str,
        audit_table: str,
        queue_url: str,
        endpoint_url: str | None = None,
    ) -> None:
        import boto3

        client_kwargs: dict[str, Any] = {"region_name": region}
        if endpoint_url:
            client_kwargs["endpoint_url"] = endpoint_url

        self.bucket = bucket
        self.queue_url = queue_url
        self.s3 = boto3.client("s3", **client_kwargs)
        self.sqs = boto3.client("sqs", **client_kwargs)
        dynamodb = boto3.resource("dynamodb", **client_kwargs)
        self.shares = dynamodb.Table(shares_table)
        self.audit = dynamodb.Table(audit_table)

    @classmethod
    def from_env(cls) -> AWSStorage:
        endpoint = os.getenv("AWS_ENDPOINT_URL") or None
        return cls(
            region=os.getenv("AWS_REGION", "ap-northeast-1"),
            bucket=os.getenv("S3_BUCKET", "vaultgate-uploads"),
            shares_table=os.getenv("DYNAMODB_SHARES_TABLE", "vaultgate_shares"),
            audit_table=os.getenv("DYNAMODB_AUDIT_TABLE", "vaultgate_audit_logs"),
            queue_url=os.environ["SQS_SCAN_QUEUE_URL"],
            endpoint_url=endpoint,
        )

    def receive_jobs(self, max_messages: int = 5, wait_seconds: int = 10) -> list[dict[str, Any]]:
        resp = self.sqs.receive_message(
            QueueUrl=self.queue_url,
            MaxNumberOfMessages=max_messages,
            WaitTimeSeconds=wait_seconds,
        )
        return resp.get("Messages", [])

    def delete_job(self, receipt_handle: str) -> None:
        self.sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=receipt_handle)

    def get_share(self, share_id: str) -> dict[str, Any] | None:
        resp = self.shares.get_item(Key={"share_id": share_id})
        return resp.get("Item")

    def download_object(self, s3_key: str, max_bytes: int) -> bytes:
        resp = self.s3.get_object(Bucket=self.bucket, Key=s3_key, Range=f"bytes=0-{max_bytes}")
        return resp["Body"].read()

    def update_scan_result(
        self,
        share_id: str,
        new_status: str,
        dlp_summary: dict[str, Any],
    ) -> None:
        self.shares.update_item(
            Key={"share_id": share_id},
            UpdateExpression="SET #s = :status, dlp_summary = :summary, scanned_at = :ts",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":status": new_status,
                ":summary": dlp_summary,
                ":ts": _now_iso(),
            },
        )

    def append_audit_event(
        self,
        share_id: str,
        event_type: str,
        outcome: str,
        details: str,
    ) -> None:
        ts = _now_iso()
        event_id = uuid.uuid4().hex[:12]
        self.audit.put_item(
            Item={
                "share_id": share_id,
                "event_sk": f"{ts}#{event_id}",
                "event_id": event_id,
                "event_type": event_type,
                "actor": "system:dlp-scanner",
                "outcome": outcome,
                "details": details,
                "timestamp": ts,
            }
        )


def parse_job_body(body: str) -> dict[str, str]:
    payload = json.loads(body)
    share_id = str(payload["share_id"])
    s3_key = str(payload["s3_key"])
    return {"share_id": share_id, "s3_key": s3_key}
