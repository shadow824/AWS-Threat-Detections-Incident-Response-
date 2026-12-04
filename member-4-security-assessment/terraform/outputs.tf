output "config_rule_names" {
  description = "Managed AWS Config rule names created when enable_config_rules=true."
  value       = [for rule in aws_config_config_rule.managed : rule.name]
}

output "config_rule_arns" {
  description = "Managed AWS Config rule ARNs."
  value       = [for rule in aws_config_config_rule.managed : rule.arn]
}

output "inspector_enabled" {
  description = "Whether this module enabled Amazon Inspector."
  value       = var.enable_inspector
}

output "macie_enabled" {
  description = "Whether this module enabled Amazon Macie."
  value       = var.enable_macie
}

output "athena_named_query_names" {
  description = "Saved Athena query names using Member 1's existing audit table/workgroup."
  value = [
    aws_athena_named_query.config_api_activity.name,
    aws_athena_named_query.inspector_macie_api_activity.name,
    aws_athena_named_query.security_configuration_changes.name,
    aws_athena_named_query.failed_security_api_calls.name,
  ]
}
