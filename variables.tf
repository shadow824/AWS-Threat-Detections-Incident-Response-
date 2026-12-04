variable "project_name" {
  description = "Short project identifier used in resource names."
  type        = string
  default     = "depi-team-5"
}

variable "aws_region" {
  description = "AWS Region for the Audit Logs deployment."
  type        = string
  default     = "us-east-1"
}

variable "log_retention_days" {
  description = "CloudWatch Logs retention in days."
  type        = number
  default     = 90
  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1827, 3653], var.log_retention_days)
    error_message = "Choose a supported CloudWatch Logs retention period."
  }
}

variable "s3_log_retention_days" {
  description = "Number of days to retain delivered audit objects in S3."
  type        = number
  default     = 365
}

variable "athena_bytes_scanned_cutoff" {
  description = "Maximum bytes scanned per Athena query, in bytes."
  type        = number
  default     = 10737418240
}


variable "network_vpc_cidr" {
  description = "CIDR block for the project network VPC created by this root stack."
  type        = string
  default     = "10.20.0.0/16"
}

variable "public_subnet_a_cidr" {
  description = "CIDR for the first public ALB subnet."
  type        = string
  default     = "10.20.1.0/24"
}

variable "public_subnet_b_cidr" {
  description = "CIDR for the second public ALB subnet in another Availability Zone."
  type        = string
  default     = "10.20.2.0/24"
}

variable "public_subnet_a_az" {
  description = "Availability Zone for the first public subnet."
  type        = string
  default     = "us-east-1a"
}

variable "public_subnet_b_az" {
  description = "Availability Zone for the second public subnet."
  type        = string
  default     = "us-east-1b"
}

variable "alb_ingress_cidr_ipv4" {
  description = "IPv4 CIDR allowed to reach the demo ALB on HTTP. Restrict this to a trusted range where possible."
  type        = string
  default     = "0.0.0.0/0"
}


# Member 3 — S3 Security integration. Empty/default values avoid changing logging
# on existing production buckets or enabling chargeable CloudTrail data events.
variable "member3_monitored_buckets" {
  description = "Additional existing S3 bucket names to receive Member 3 server access logging. The root automatically includes the existing Member 1 audit bucket and Member 2 ALB log bucket. Do not repeat those buckets, include the Member 3 destination bucket, or include buckets whose logging is already managed elsewhere."
  type        = list(string)
  default     = []
}

variable "member3_create_simulation_bucket" {
  description = "Create a separate dummy-data lab bucket for Member 3. Disabled by default."
  type        = bool
  default     = false
}

variable "member3_evidence_retention_days" {
  description = "Default Object Lock GOVERNANCE retention on Member 3 evidence objects."
  type        = number
  default     = 7
}

variable "member3_enable_access_analyzer" {
  description = "Create an account-level Access Analyzer for Member 3. Enable only after checking for an existing analyzer."
  type        = bool
  default     = false
}

variable "member3_storage_role_name" {
  description = "Optional existing IAM role to receive Member 3's S3 evidence read policy. Empty means do not attach."
  type        = string
  default     = ""
}

variable "cloudtrail_data_event_bucket_arns" {
  description = "Optional S3 bucket/prefix ARNs for CloudTrail object-level data events, e.g. arn:aws:s3:::bucket/. CloudTrail data events can incur additional charges."
  type        = list(string)
  default     = []
}


# Member 4 — Security Assessment. Paid/usage-based services remain opt-in.
variable "member4_enable_config_rules" {
  description = "Create Member 4 AWS Config managed compliance rules. Rule evaluations may incur charges."
  type        = bool
  default     = true
}

variable "member4_enable_inspector" {
  description = "Enable Amazon Inspector EC2 scanning for Member 4. Usage may incur charges."
  type        = bool
  default     = true
}

variable "member4_enable_macie" {
  description = "Enable Amazon Macie for Member 4. Usage may incur charges."
  type        = bool
  default     = true
}


# Member 5 — Detection & Response. Account-level services are opt-in to avoid surprise charges.
variable "member5_enable_guardduty" {
  type        = bool
  default     = true
  description = "Enable GuardDuty. Usage-based charges may apply; review account billing and existing detector before apply."
}
variable "member5_enable_security_hub" {
  type        = bool
  default     = false
  description = "Enable Security Hub and the configured security standard. Usage-based charges may apply; review account status before apply."
}
variable "member5_enable_detective" {
  type        = bool
  default     = true
  description = "Enable Amazon Detective. Usage-based charges may apply; review existing behavior graphs and billing before apply."
}
variable "member5_enable_automatic_tagging" {
  type        = bool
  default     = true
  description = "Allow non-disruptive incident tagging via SSM Automation; no instance isolation or shutdown."
}


# Member 1 — Audit S3 change notifications.
# Required input: Terraform prompts the operator for this value if it is not
# supplied through terraform.tfvars or -var.
variable "audit_alert_email" {
  description = "Email address that will receive Audit S3 security alerts. Enter an address you can access; confirm the SNS subscription email after apply."
  type        = string

  validation {
    condition     = can(regex("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$", var.audit_alert_email))
    error_message = "Enter a valid email address for the SNS alert subscription."
  }
}
