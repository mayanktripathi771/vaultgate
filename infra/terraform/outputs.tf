output "s3_bucket_name" {
  value = aws_s3_bucket.uploads.bucket
}

output "shares_table_name" {
  value = aws_dynamodb_table.shares.name
}

output "audit_table_name" {
  value = aws_dynamodb_table.audit_logs.name
}

output "scan_queue_url" {
  value = aws_sqs_queue.scan_jobs.url
}

output "scan_dlq_url" {
  value = aws_sqs_queue.scan_dlq.url
}

output "ecr_api_repository_url" {
  value = aws_ecr_repository.api.repository_url
}

output "ecr_scanner_repository_url" {
  value = aws_ecr_repository.scanner.repository_url
}

output "ecs_cluster_name" {
  value = aws_ecs_cluster.main.name
}
