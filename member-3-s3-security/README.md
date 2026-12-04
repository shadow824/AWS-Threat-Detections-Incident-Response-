# Member 3 — S3 Security & Data Analytics

This workstream is integrated as a Terraform child module under the shared root. It uses the existing root provider, remote backend, CloudTrail trail, Athena workgroup, and Member 1 audit Glue database.

## Included resources
- Dedicated S3 Server Access Logs destination bucket (SSE-S3, Block Public Access, TLS-only bucket policy, lifecycle expiry).
- S3 evidence bucket with versioning and Object Lock GOVERNANCE retention.
- Optional lab-only simulation bucket (disabled by default).
- S3 Server Access Logging on explicitly configured source buckets.
- Glue database/table for S3 server access logs and saved Athena named queries.
- Optional read policy for an existing storage role.
- Optional account-level IAM Access Analyzer (disabled by default).

## Deliberately not included
- No backend or provider configuration in the child module.
- No second CloudTrail trail, AWS Config recorder, Athena workgroup, Flow Logs, ALB logs bucket, or central audit bucket.
- No Member 4 or Member 5 resources.
- No script that makes a bucket public. The historical CASE-001 report remains documentation only.

## Configuration
Root variables are defined in the top-level `variables.tf` and shown in `terraform.tfvars.example`:

- `member3_monitored_buckets`: additional existing source bucket names for S3 server access logging. The root automatically supplies the existing Member 1 audit bucket and Member 2 ALB log bucket; default `[]` means no extra buckets are added.
- `member3_create_simulation_bucket`: default `false`; turn on only for a separate lab bucket with dummy data.
- `member3_evidence_retention_days`: Object Lock GOVERNANCE retention (default 7 days).
- `member3_enable_access_analyzer`: default `false`; check for an existing account-level analyzer before enabling.
- `member3_storage_role_name`: optional existing role name; empty means the policy is created but not attached.
- `cloudtrail_data_event_bucket_arns`: optional exact S3 bucket/prefix ARNs for object-level CloudTrail data events. This updates Member 1's existing trail and can incur additional charges.

To enable both S3 server access logs and CloudTrail object-level events for a source bucket, add its bucket name to `member3_monitored_buckets` and its ARN (for example `arn:aws:s3:::bucket-name/`) to `cloudtrail_data_event_bucket_arns`. These are separate logging mechanisms. Do not include the Member 3 access-log destination bucket in either list.

## Athena integration
- S3 server access log queries (`sal_*`) run in the Member 3 `s3_security` database.
- CloudTrail queries (`ct_*`) run in Member 1's existing `audit_logs` database and use the existing `cloudtrail_events` Glue table.
- `ct_02` and `ct_03` need S3 data events enabled for the relevant bucket ARN; without that optional selector they return no object-level events.
- All saved queries use the existing root workgroup `depi-team-5-audit` through a module input; no second workgroup is created.

## Operational notes
- S3 Server Access Logs are best-effort and may be delayed. They are not a real-time alerting source.
- Object Lock GOVERNANCE retention can prevent deletion of evidence objects until retention expires. Review retention before applying.
- The Access Analyzer is account-level and may conflict with an existing analyzer of the same type/region.
- The included `scripts/collect_evidence.sh` and `scripts/public_bucket_scan.sh` are optional AWS CLI utilities, not Terraform resources. Review permissions and target bucket names before use.
- `docs/S3_Forensics_Report.md` and `docs/S3_Security_Findings.md` describe a historical dummy-data lab. They do not prove that this integrated module has been deployed or tested in the current account.

## Deploy safely
Run all Terraform commands from the project root, not from this module directory. Review the plan with the AWS account owner before applying; S3, Athena, CloudTrail data events, and Access Analyzer may incur charges.
