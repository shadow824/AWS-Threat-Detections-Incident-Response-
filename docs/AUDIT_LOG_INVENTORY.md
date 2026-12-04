# Audit Log Inventory — Member 1

| Source | Collection mechanism | Destination | Retention / query |
|---|---|---|---|
| AWS API management activity | CloudTrail management events, all regions | S3 `cloudtrail/` and CloudWatch Log Group | S3 lifecycle: 365 days; CloudWatch: 90 days; Athena |
| AWS resource configuration history/snapshots | AWS Config recorder and delivery channel | S3 `config/` | S3 lifecycle: 365 days |
| Athena query outputs | Athena workgroup | S3 `athena/results/` | Same bucket lifecycle |
| CloudTrail delivery integrity | CloudTrail log file validation | S3 digest files under CloudTrail prefix | Retained with CloudTrail objects |

## Scope
- One AWS account; no AWS Organizations dependency.
- Management events: read and write.
- CloudTrail is configured as a multi-region trail within the same account.
- Data events (such as per-object S3 reads) are not enabled by this baseline; they can be added if explicitly required.
- CloudWatch Logs stores the CloudTrail stream. AWS Config delivers configuration history and snapshots to S3.
