# Architecture Decision Records (ADRs)

Short records documenting the key engineering tradeoffs in VaultGate.

## ADR-001: Direct S3 Uploads via Presigned URLs
- **Decision:** Clients request a short-lived presigned S3 PUT URL from the Go API and upload directly to S3.
- **Why:** Prevents the API container from buffering large files in memory, reduces egress cost/latency, and keeps the S3 bucket completely private with public access blocked.
- **Tradeoff:** Requires a two-step flow (`POST /shares` → PUT S3 → `POST /shares/{id}/finalize`) and explicit bucket CORS rules.

## ADR-002: Decoupled Go API + Python DLP Worker via SQS & DLQ
- **Decision:** Run DLP inspection asynchronously in a separate Python worker consuming from SQS with a dead-letter queue (`maxReceiveCount = 3`).
- **Why:** Keeps upload finalization fast and non-blocking; isolates CPU/regex/entropy scanning from API latency; guarantees retry & failure visibility via the DLQ.
- **Tradeoff:** Eventual consistency — shares briefly sit in `SCANNING` before transitioning to `READY` or `QUARANTINED`. Mitigated with SSE live updates (`GET /api/v1/shares/{id}/events`).

## ADR-003: Atomic Download Enforcement with DynamoDB Conditional Updates
- **Decision:** Enforce `status = READY`, `expires_at > now`, and `download_count < max_downloads` inside a single DynamoDB `UpdateItem` conditional expression.
- **Why:** Eliminates read-modify-write race conditions when multiple recipients hit a one-time link simultaneously.

## ADR-004: Redact-Before-Persist DLP Guarantee
- **Decision:** Every detector redacts matched values (`AKIA****MPLE`, `a***@example.jp`, `****-****-****-0366`) before returning findings from the scan engine.
- **Why:** Storing raw leaked secrets inside a metadata database or log stream would widen the blast radius of any leak.

## ADR-005: LocalStack for Zero-Cost Local Replication
- **Decision:** Mirror the exact AWS service APIs (`S3`, `DynamoDB`, `SQS`) locally using LocalStack in `docker-compose.yml`.
- **Why:** Developers and reviewers can run the entire distributed architecture locally with zero AWS credentials or billing risk, while production Terraform targets Tokyo (`ap-northeast-1`).
