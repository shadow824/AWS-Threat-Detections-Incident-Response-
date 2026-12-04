# Member 3 Integration Status

| Area | Integrated behavior | Default state |
|---|---|---|
| S3 server access log destination | Dedicated bucket, separate from Member 1 audit and Member 2 ALB log buckets | Created by root apply |
| Evidence bucket | Versioning + Object Lock GOVERNANCE | Created by root apply; retention 7 days |
| Source bucket logging | Existing Member 1 audit bucket + Member 2 ALB log bucket, plus optional `member3_monitored_buckets` | Enabled on those two existing buckets by root apply |
| Simulation bucket | Separate dummy-data bucket | Disabled |
| S3 Athena DB/table | `s3_security.s3_access_logs` | Created by root apply |
| `sal_*` saved queries | Member 3 Athena DB, shared root workgroup | Created by root apply |
| `ct_*` saved queries | Existing `audit_logs.cloudtrail_events` table and shared root workgroup | Created by root apply; object-level queries require data events |
| CloudTrail S3 data events | Dynamic selector on existing Member 1 trail | Disabled unless ARNs are supplied |
| Access Analyzer | Account-level analyzer | Disabled |
| Existing storage-role policy attachment | Attach only when a role name is supplied | Not attached |

## Not merged

The source archive's duplicate `backend.tf`, `versions.tf`, `main.tf`, `s3_bucket.tf`, `cloudtrail.tf`, `config_recorder.tf`, `athena.tf`, `elb_logs.tf`, and `vpc_flowlogs.tf` were not copied into this child module. They overlap with the existing root/Member 1/Member 2 ownership. Member 4 and Member 5 Terraform resources, Lambda functions, and automatic EC2 isolation resources were also excluded.

No Terraform validation or AWS deployment was run while preparing this archive. Run `terraform fmt -recursive`, `terraform init`, `terraform validate`, and inspect `terraform plan` from the root before any apply. Confirm the backend workspace remains `default` and the plan does not destroy or replace existing Member 1/Member 2 resources.
