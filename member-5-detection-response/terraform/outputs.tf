output "member5_detection_response_handoff" {
  description = "Member 5 service states, response automation, and cross-member integration references."
  value = {
    guardduty_enabled        = var.enable_guardduty
    security_hub_enabled     = var.enable_security_hub
    detective_enabled        = var.enable_detective
    lambda_function_name     = aws_lambda_function.finding_handler.function_name
    ssm_document_name        = aws_ssm_document.incident_marker.name
    ssm_automation_role_arn  = aws_iam_role.ssm_automation.arn
    custom_action_identifier = var.enable_security_hub ? aws_securityhub_action_target.investigate[0].identifier : null
    integration = {
      cloudtrail_name          = var.audit_trail_name
      cloudtrail_log_group     = var.audit_log_group_name
      vpc_id                   = var.vpc_id
      flow_logs_group          = var.flow_logs_group_name
      rejected_flows_alarm     = var.rejected_flows_alarm_name
      s3_access_log_bucket     = var.s3_access_log_bucket
      s3_evidence_bucket       = var.s3_evidence_bucket
      config_rule_names        = var.member4_config_rule_names
      inspector_enabled        = var.member4_inspector_enabled
      macie_enabled            = var.member4_macie_enabled
    }
  }
}

output "guardduty_detector_id" {
  value = var.enable_guardduty ? aws_guardduty_detector.this[0].id : null
}
output "securityhub_action_target_arn" {
  value = var.enable_security_hub ? aws_securityhub_action_target.investigate[0].arn : null
}
output "detective_graph_arn" {
  value = var.enable_detective ? aws_detective_graph.this[0].graph_arn : null
}
