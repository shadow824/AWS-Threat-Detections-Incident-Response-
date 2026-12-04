# Member 3 variables. account_id, region, environment and athena_workgroup_name
# already exist in Member 1's variables.tf - not redeclared here.

variable "monitored_buckets" {
  description = "Existing buckets to enable S3 server access logging on. Add the same names to cloudtrail_data_event_buckets (Member 1) to also get CloudTrail data events."
  type        = list(string)
  default     = []
}

variable "create_simulation_bucket" {
  description = "Create a dummy-data bucket used by scripts/simulate_s3_incident.sh"
  type        = bool
  default     = true
}

variable "s3_logs_expire_days" {
  description = "Days to keep server access logs"
  type        = number
  default     = 365
}

variable "evidence_retention_days" {
  description = "Object Lock (GOVERNANCE) default retention on the evidence bucket. Keep small in a lab: locked objects block terraform destroy until they expire."
  type        = number
  default     = 7
}

variable "member3_athena_database" {
  description = "Glue/Athena database holding Member 3 tables"
  type        = string
  default     = "s3_security"
}

variable "storage_role_name" {
  description = "Name of Member 1's storage role (audit-read-storage-<env>). Leave empty to skip attaching the read policy."
  type        = string
  default     = ""
}

variable "enable_access_analyzer" {
  description = "Create an account-level IAM Access Analyzer (finds externally shared S3 buckets). Only one per region/type is allowed."
  type        = bool
  default     = false
}
