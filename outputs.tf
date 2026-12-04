output "aws_account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "audit_bucket_name" {
  value = aws_s3_bucket.audit.bucket
}

output "cloudtrail_name" {
  value = aws_cloudtrail.audit.name
}

output "cloudwatch_log_group" {
  value = aws_cloudwatch_log_group.cloudtrail.name
}

output "config_recorder_name" {
  value = aws_config_configuration_recorder.audit.name
}

output "athena_database" {
  value = local.athena_database
}

output "athena_workgroup" {
  value = aws_athena_workgroup.audit.name
}

output "athena_results_location" {
  value = "s3://${aws_s3_bucket.audit.bucket}/athena/results/"
}

output "athena_cloudtrail_table" {
  description = "Glue Data Catalog table queried by Athena."
  value       = aws_glue_catalog_table.cloudtrail_events.name
}


output "network_vpc_id" {
  description = "VPC created by the root stack and monitored by Member 2 Flow Logs."
  value       = aws_vpc.network.id
}

output "network_alb_arn" {
  description = "Application Load Balancer with access logging enabled."
  value       = aws_lb.network.arn
}

output "network_alb_dns_name" {
  description = "DNS name of the project network ALB."
  value       = aws_lb.network.dns_name
}

output "network_public_subnet_ids" {
  description = "Public subnet IDs used by the network ALB."
  value       = [aws_subnet.public_a.id, aws_subnet.public_b.id]
}


output "member3_s3_security_handoff" {
  description = "Member 3 S3 log/evidence buckets and Athena integration details."
  value       = module.member3_s3_security.member3_s3_security_handoff
}


output "member4_security_assessment" {
  description = "Member 4 managed Config rules, optional assessment services, and saved Athena query names."
  value       = module.member4_security_assessment
}


output "member5_detection_response" {
  description = "Member 5 Detection & Response service states and integration handoff."
  value       = module.member5_detection_response.member5_detection_response_handoff
}


output "audit_security_alerts_topic_arn" {
  description = "SNS topic receiving CloudWatch alerts for attempted changes to the Audit S3 bucket."
  value       = aws_sns_topic.audit_security_alerts.arn
}

output "audit_security_alert_email_subscription_created" {
  description = "Whether an email subscription resource was configured; recipient must confirm the SNS email."
  value       = length(aws_sns_topic_subscription.audit_security_alerts_email) > 0
}
