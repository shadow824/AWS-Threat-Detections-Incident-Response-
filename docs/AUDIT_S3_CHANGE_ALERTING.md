# Audit S3 Change Attempt Alerting

## What was added
- One SNS topic for centralized Audit S3 security alerts.
- Optional email subscription controlled by `audit_alert_email` (empty by default).
- Three CloudWatch Logs metric filters and alarms:
  - Bucket policy, ACL, and public-access configuration attempts.
  - Bucket encryption, versioning, and lifecycle configuration attempts.
  - Bucket deletion attempts.
- CloudWatch alarms publish to the SNS topic.

## Detection semantics
The filters inspect CloudTrail management events delivered to the existing
`/aws/cloudtrail/<project_name>` CloudWatch Log Group. They match API requests
targeting the exact Audit S3 bucket and do not filter on `errorCode`, so both
successful and denied API attempts can be counted.

This detects an API request that was actually submitted to AWS. It cannot detect
a person's unsubmitted intention or thought to change a setting.

## Email setup
`audit_alert_email` is a required Terraform input. The operator can either:
- enter their own reachable email address in `terraform.tfvars` (copy
  `terraform.tfvars.example` and replace `you@example.com`), or
- leave it out of the tfvars file and enter the address when Terraform prompts
  during `plan`/`apply`.

After apply, the recipient must confirm the SNS subscription using the AWS
confirmation email. Until confirmation, the subscription remains pending and
email notifications will not be delivered. Never hardcode a personal email in
the shared project archive.

## Operational notes
- CloudTrail delivery and CloudWatch metric/alarm evaluation are not instantaneous.
- A metric filter only evaluates events arriving after it exists; it does not
  backfill historical log events.
- This addition monitors bucket-level configuration APIs. It does not detect
  every possible object-level read/write/delete operation.
- Review Terraform plan and AWS costs before apply. SNS notifications and
  CloudWatch metrics/alarms may incur charges.
