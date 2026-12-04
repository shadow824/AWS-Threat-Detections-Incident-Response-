variable "project_name" {
  description = "Shared project identifier used for resource names."
  type        = string
}

variable "aws_region" {
  description = "AWS region used by the shared root provider."
  type        = string
}

variable "audit_database_name" {
  description = "Existing Member 1 Glue database used by CloudTrail S3 queries."
  type        = string
}

variable "audit_workgroup_name" {
  description = "Existing Member 1 Athena workgroup; this module does not create another workgroup."
  type        = string
}

variable "monitored_buckets" {
  description = "Existing S3 source bucket names to configure for server access logging. Do not include log destination buckets or buckets whose logging is managed elsewhere."
  type        = list(string)
  default     = []
}

variable "create_simulation_bucket" {
  description = "Create an isolated dummy-data lab bucket. Disabled by default."
  type        = bool
  default     = false
}

variable "s3_logs_expire_days" {
  description = "Days to retain S3 server access logs in the dedicated destination bucket."
  type        = number
  default     = 365
  validation {
    condition     = var.s3_logs_expire_days >= 1
    error_message = "s3_logs_expire_days must be at least 1."
  }
}

variable "evidence_retention_days" {
  description = "Default Object Lock GOVERNANCE retention for evidence objects. Locked objects can prevent deletion until retention expires."
  type        = number
  default     = 7
  validation {
    condition     = var.evidence_retention_days >= 1 && var.evidence_retention_days <= 36500
    error_message = "evidence_retention_days must be between 1 and 36500."
  }
}

variable "member3_athena_database" {
  description = "Glue database created by Member 3 for S3 server access logs."
  type        = string
  default     = "s3_security"
}

variable "storage_role_name" {
  description = "Optional existing IAM role to attach the Member 3 read/evidence policy to. Leave empty to create the policy without attaching it."
  type        = string
  default     = ""
}

variable "enable_access_analyzer" {
  description = "Create an account-level IAM Access Analyzer. Enable only after confirming no analyzer of the same type already exists in this account and region."
  type        = bool
  default     = false
}
