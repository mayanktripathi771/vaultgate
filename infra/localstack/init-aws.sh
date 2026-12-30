#!/usr/bin/env bash
set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-ap-northeast-1}"
BUCKET="${S3_BUCKET:-vaultgate-uploads}"
SHARES_TABLE="${DYNAMODB_SHARES_TABLE:-vaultgate_shares}"
AUDIT_TABLE="${DYNAMODB_AUDIT_TABLE:-vaultgate_audit_logs}"
QUEUE_NAME="vaultgate-scan-jobs"
DLQ_NAME="vaultgate-scan-jobs-dlq"

echo "[localstack-init] Bootstrapping VaultGate AWS resources in region ${REGION}..."

# 1. S3 bucket with CORS for direct browser presigned PUT/GET uploads
awslocal s3api create-bucket \
  --bucket "${BUCKET}" \
  --create-bucket-configuration LocationConstraint="${REGION}" \
  || true

awslocal s3api put-bucket-cors \
  --bucket "${BUCKET}" \
  --cors-configuration '{
    "CORSRules": [
      {
        "AllowedHeaders": ["*"],
        "AllowedMethods": ["GET", "PUT", "HEAD"],
        "AllowedOrigins": ["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"],
        "ExposeHeaders": ["ETag"],
        "MaxAgeSeconds": 3000
      }
    ]
  }'

# Block all public access by default — access is exclusively via short-lived presigned URLs
awslocal s3api put-public-access-block \
  --bucket "${BUCKET}" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# 2. SQS dead-letter queue and primary scan job queue
awslocal sqs create-queue \
  --queue-name "${DLQ_NAME}" \
  --attributes '{"MessageRetentionPeriod":"1209600"}' >/dev/null

DLQ_URL="$(awslocal sqs get-queue-url --queue-name "${DLQ_NAME}" --query 'QueueUrl' --output text)"
DLQ_ARN="$(awslocal sqs get-queue-attributes --queue-url "${DLQ_URL}" --attribute-names QueueArn --query 'Attributes.QueueArn' --output text)"

awslocal sqs create-queue \
  --queue-name "${QUEUE_NAME}" \
  --attributes "{
    \"VisibilityTimeout\": \"60\",
    \"ReceiveMessageWaitTimeSeconds\": \"10\",
    \"RedrivePolicy\": \"{\\\"deadLetterTargetArn\\\":\\\"${DLQ_ARN}\\\",\\\"maxReceiveCount\\\":\\\"3\\\"}\"
  }" >/dev/null

# 3. DynamoDB shares table with GSI for owner listing + native TTL auto-expiration
awslocal dynamodb create-table \
  --table-name "${SHARES_TABLE}" \
  --attribute-definitions \
    AttributeName=share_id,AttributeType=S \
    AttributeName=owner_id,AttributeType=S \
    AttributeName=created_at,AttributeType=S \
  --key-schema \
    AttributeName=share_id,KeyType=HASH \
  --global-secondary-indexes '[
    {
      "IndexName": "owner_id-created_at-index",
      "KeySchema": [
        {"AttributeName": "owner_id", "KeyType": "HASH"},
        {"AttributeName": "created_at", "KeyType": "RANGE"}
      ],
      "Projection": {"ProjectionType": "ALL"}
    }
  ]' \
  --billing-mode PAY_PER_REQUEST \
  >/dev/null 2>&1 || true

awslocal dynamodb update-time-to-live \
  --table-name "${SHARES_TABLE}" \
  --time-to-live-specification Enabled=true,AttributeName=expires_at \
  >/dev/null 2>&1 || true

# 4. DynamoDB immutable audit log table
awslocal dynamodb create-table \
  --table-name "${AUDIT_TABLE}" \
  --attribute-definitions \
    AttributeName=share_id,AttributeType=S \
    AttributeName=event_sk,AttributeType=S \
  --key-schema \
    AttributeName=share_id,KeyType=HASH \
    AttributeName=event_sk,KeyType=RANGE \
  --billing-mode PAY_PER_REQUEST \
  >/dev/null 2>&1 || true

echo "[localstack-init] Done. Bucket=${BUCKET}, Tables=${SHARES_TABLE},${AUDIT_TABLE}, Queues=${QUEUE_NAME},${DLQ_NAME}"
