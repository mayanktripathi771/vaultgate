# VaultGate

**Zero-trust temporary file & secret sharing platform with asynchronous Data Loss Prevention (DLP) scanning, access policies, immutable audit logs, and a Unix-friendly CLI.**

Built with **Go**, **Python**, **React + TypeScript**, **AWS (S3, DynamoDB, SQS, ECR, ECS Fargate)**, **LocalStack**, **Docker**, **Terraform**, and **GitHub Actions**.

---

## Architecture

```mermaid
flowchart LR
    Browser["Web UI (React + TS)"] -->|REST + SSE| API["Go API Service"]
    CLI["vaultgate CLI (Go)"] -->|REST| API
    API -->|Presigned PUT / GET| S3["AWS S3 / LocalStack"]
    API -->|Metadata, TTL, Audit Logs| DDB["DynamoDB / LocalStack"]
    API -->|Scan job| SQS["SQS + DLQ / LocalStack"]
    Browser -->|Direct Upload / Download| S3
    SQS -->|Long-poll| Worker["Python DLP Worker"]
    Worker -->|Range read| S3
    Worker -->|Redacted verdict| DDB
```

## Key Features
- **Zero-trust presigned uploads & downloads** — S3 bucket blocks all public access; the API server never buffers uploaded file payloads.
- **Asynchronous DLP scanning (`Python`)** — Detects AWS keys, GitHub/Slack tokens, Google API keys, private key headers, JWTs, emails, Luhn-validated credit cards, and high-entropy secrets assigned to sensitive keys.
- **Redact-before-persist guarantee** — Findings store masked snippets (`AKIA****MPLE`, `a***@example.jp`) so raw secrets are never logged or stored in DynamoDB.
- **Atomic policy enforcement** — DynamoDB conditional updates prevent race conditions on `max_downloads`, TTL expiration, and quarantine blocking.
- **Immutable audit trail** — Records creation, finalization, scan verdict, download grants/denials, and revocation with anonymized recipient actors.
- **Live scan updates (SSE)** — Dashboard streams status transitions (`SCANNING → READY | QUARANTINED`) via Server-Sent Events.
- **Unix CLI (`Go`)** — Zero-dependency `vaultgate` binary for sharing and fetching files directly from the terminal.
- **Cloud-native IaC & CI/CD** — Terraform provisioning encrypted S3, DynamoDB (GSI + TTL + PITR), SQS + DLQ, ECR, ECS, and least-privilege IAM roles; GitHub Actions validating Python, Go (`-race`), TypeScript, Terraform, and Docker builds.

## Quick Start (LocalStack — Zero AWS Cost)

```bash
# 1. Start LocalStack, Go API, Python DLP scanner, and React/TS web app
make up

# 2. Open the dashboard
open http://localhost:5173
```

> **Previewing without Docker:** Start `cd web && npm install && npm run dev` and click **Preview UI (Offline Demo Data)** on the sign-in screen.

## CLI Usage

```bash
make build-cli

./cli/vaultgate/bin/vaultgate login -email mayank@example.com
./cli/vaultgate/bin/vaultgate share -ttl 24h -max-downloads 1 -dlp block ./notes.txt
./cli/vaultgate/bin/vaultgate list
./cli/vaultgate/bin/vaultgate status <share-id>
./cli/vaultgate/bin/vaultgate get <share-id> -out ./downloaded.txt
./cli/vaultgate/bin/vaultgate revoke <share-id>
```

## Running Tests & Checks

```bash
make test         # Run Python, Go (-race), and TypeScript checks
make lint         # Run ruff, go vet, and tsc --noEmit
make tf-validate  # Format-check and validate Terraform
```

## Repository Structure

```text
services/api/        Go 1.22 REST API (AWS SDK v2, stdlib HS256 JWT, SSE, rate limiter)
services/scanner/    Python 3.12 async DLP worker (regex, Luhn, Shannon entropy, redactor)
cli/vaultgate/       Zero-dependency Go Unix CLI
web/                 React 18 + TypeScript + Vite SPA (Nginx Alpine container)
infra/localstack/    Local AWS bootstrap script (S3, DynamoDB, SQS + DLQ)
infra/terraform/     Production AWS IaC (ap-northeast-1, least-privilege IAM)
docs/decisions.md    Architecture Decision Records (ADRs)
.github/workflows/   GitHub Actions CI pipeline
```

## Security Notes
- Dev login (`POST /api/v1/auth/dev-login`) is enabled only when `DEV_LOGIN_ENABLED=true`. In production, set `DEV_LOGIN_ENABLED=false` and configure your OIDC provider (`OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`).
- All sample keys in unit tests are synthetic/non-functional fixtures split across string literals.

## License
[MIT](LICENSE)
