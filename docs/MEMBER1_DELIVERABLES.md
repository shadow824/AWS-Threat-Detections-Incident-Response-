# Member 1 Task Mapping

| Tracker task / deliverable | Implemented artifact |
|---|---|
| AWS CloudTrail Organization Trail | `aws_cloudtrail.audit` — single-account trail |
| CloudWatch Logs | `aws_cloudwatch_log_group.cloudtrail` |
| CloudTrail integration with S3 and CloudWatch | `aws_cloudtrail.audit`, S3 bucket and IAM role |
| Log Retention Policies | CloudWatch retention + S3 lifecycle |
| AWS Config Audit Logs | Config recorder, delivery channel, role and bucket permissions |
| Audit Log Inventory | `AUDIT_LOG_INVENTORY.md` |
| Athena Queries – CloudTrail | `athena/*.sql` |
| Log Architecture Diagram | `ARCHITECTURE.md` |
| CloudTrail Configuration | Terraform resource + outputs |
| CloudWatch Log Groups | Terraform resource + output |
| Log Retention Policy | Terraform settings |
| Audit Queries | SQL files |
| Log Architecture Diagram | Mermaid diagram |
