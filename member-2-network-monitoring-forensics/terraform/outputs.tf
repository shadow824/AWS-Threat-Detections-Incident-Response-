output "vpc_flow_log_id" {
  description = "VPC Flow Log ID for the root-created VPC."
  value       = aws_flow_log.vpc.id
}

output "vpc_flow_logs_group_name" {
  description = "CloudWatch Log Group receiving VPC Flow Logs."
  value       = aws_cloudwatch_log_group.vpc_flow_logs.name
}

output "rejected_flows_alarm_name" {
  description = "CloudWatch alarm for rejected-flow spikes."
  value       = aws_cloudwatch_metric_alarm.rejected_flows.alarm_name
}

output "alb_logs_bucket_name" {
  description = "Private S3 bucket for ALB access logs. Configure the ALB to write to this bucket."
  value       = try(aws_s3_bucket.alb_logs[0].bucket, null)
}

output "alb_logs_prefix" {
  value = var.alb_logs_prefix
}
