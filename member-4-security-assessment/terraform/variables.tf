variable "project_name" {
  description = "Shared project name used for resource tags and names."
  type        = string
}

variable "audit_database_name" {
  description = "Existing Glue/Athena audit database created by Member 1."
  type        = string
}

variable "audit_workgroup_name" {
  description = "Existing Athena workgroup created by Member 1."
  type        = string
}

variable "enable_config_rules" {
  description = "Create managed AWS Config compliance rules. Rule evaluations may incur charges."
  type        = bool
  default     = true
}

variable "enable_inspector" {
  description = "Enable Amazon Inspector EC2 scanning. Usage may incur charges."
  type        = bool
  default     = true
}

variable "enable_macie" {
  description = "Enable Amazon Macie in this account and region. Usage may incur charges."
  type        = bool
  default     = true
}

variable "inspector_resource_types" {
  description = "Inspector resource types to enable when Inspector is explicitly enabled."
  type        = list(string)
  default     = ["EC2"]
  validation {
    condition     = length(var.inspector_resource_types) > 0 && alltrue([for t in var.inspector_resource_types : contains(["EC2", "ECR", "LAMBDA", "LAMBDA_CODE"], t)])
    error_message = "Inspector resource types must be selected from EC2, ECR, LAMBDA, LAMBDA_CODE."
  }
}

variable "macie_finding_publishing_frequency" {
  description = "Macie finding publishing frequency when Macie is enabled."
  type        = string
  default     = "FIFTEEN_MINUTES"
  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.macie_finding_publishing_frequency)
    error_message = "Choose FIFTEEN_MINUTES, ONE_HOUR, or SIX_HOURS."
  }
}
