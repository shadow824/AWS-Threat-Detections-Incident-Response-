variable "project_name" { type = string }
variable "aws_region" { type = string }
variable "account_id" { type = string }
variable "enable_guardduty" {
  description = "Enable GuardDuty. Usage-based service; review account billing and existing detector before enabling."
  type        = bool
  default     = true
}
variable "enable_security_hub" {
  description = "Enable Security Hub and the AWS Foundational Security Best Practices standard. Usage-based service."
  type        = bool
  default     = false
}
variable "enable_detective" {
  description = "Create an Amazon Detective behavior graph. Usage-based service; keep disabled until explicitly approved."
  type        = bool
  default     = true
}
variable "enable_automatic_tagging" {
  description = "Allow event-driven automation to add an incident marker tag to implicated EC2 instances. Does not stop or isolate instances."
  type        = bool
  default     = true
}
variable "audit_trail_name" { type = string }
variable "audit_log_group_name" { type = string }
variable "vpc_id" { type = string }
variable "flow_logs_group_name" { type = string }
variable "rejected_flows_alarm_name" { type = string }
variable "s3_access_log_bucket" { type = string }
variable "s3_evidence_bucket" { type = string }
variable "member4_config_rule_names" { type = list(string) }
variable "member4_inspector_enabled" { type = bool }
variable "member4_macie_enabled" { type = bool }

