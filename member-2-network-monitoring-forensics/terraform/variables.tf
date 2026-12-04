variable "project_name" {
  description = "Shared project identifier used by Member 1."
  type        = string
  default     = "depi-team-5"
}

variable "aws_region" {
  description = "Must match the existing root provider region."
  type        = string
  default     = "us-east-1"
}

variable "vpc_id" {
  description = "VPC ID created by the root network foundation and passed into this child module; required."
  type        = string
}

variable "create_alb_logs_bucket" {
  description = "Create a dedicated private S3 destination for ALB access logs. Does not modify an ALB."
  type        = bool
  default     = true
}

variable "alb_logs_prefix" {
  description = "S3 prefix configured in the ALB access_logs block."
  type        = string
  default     = "alb"
}

variable "alb_logs_retention_days" {
  description = "Retention period for ALB access log objects."
  type        = number
  default     = 365
}

variable "flow_logs_retention_days" {
  description = "CloudWatch retention for VPC Flow Logs."
  type        = number
  default     = 90
}

variable "rejected_flows_alarm_threshold" {
  description = "Rejected flow records in one five-minute period that trigger the alarm. Tune after observing baseline traffic."
  type        = number
  default     = 100
}

variable "tags" {
  description = "Additional tags inherited from the project root."
  type        = map(string)
  default     = {}
}
