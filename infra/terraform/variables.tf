variable "aws_region" {
  description = "AWS region for VaultGate infrastructure (default Tokyo for HENNGE alignment)."
  type        = string
  default     = "ap-northeast-1"
}

variable "environment" {
  description = "Deployment environment name (dev, staging, prod)."
  type        = string
  default     = "dev"
}

variable "project_prefix" {
  description = "Prefix applied to AWS resource names."
  type        = string
  default     = "vaultgate"
}

variable "allowed_cors_origins" {
  description = "Browser origins permitted to upload/download via presigned S3 URLs."
  type        = list(string)
  default     = ["http://localhost:5173"]
}

variable "object_retention_days" {
  description = "Hard safety-net lifecycle deletion for S3 objects."
  type        = number
  default     = 14
}
