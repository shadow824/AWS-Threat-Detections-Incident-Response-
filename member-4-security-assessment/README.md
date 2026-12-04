# Member 4 - Security Assessment

This is a Terraform child module integrated into the shared DEPI Team 5 root stack.
It reuses the root AWS provider/backend, Member 1's AWS Config recorder, CloudTrail
Glue table, Athena database and Athena workgroup, and the existing Member 2/3 resources.

## Included implementation

- Twelve AWS-managed AWS Config compliance rules, created only when
  `member4_enable_config_rules = true`.
- Optional Amazon Inspector EC2 scanning, off by default.
- Optional Amazon Macie, off by default.
- Four saved Athena named queries against Member 1's existing `audit_logs.cloudtrail_events`
  table and workgroup. Terraform creates the saved query definitions; it does not run them.
- Assessment, vulnerability review, root-cause analysis, Trusted Advisor review, and
  controlled remediation guidance in `docs/`.

## Shared-resource boundaries

This module does NOT create a second backend, provider, AWS Config recorder, delivery
channel, CloudTrail trail, Athena database/workgroup, S3 audit bucket, VPC, Security Hub,
GuardDuty detector, EventBridge rules, or Lambda response functions.

The AWS Config recorder is owned by the existing shared root stack (Member 1). Config
rules depend on that recorder being active; the root module call explicitly depends on
its recorder status resource.

## Cost and safety notice

In this integrated package, `member4_enable_config_rules`, `member4_enable_inspector`, and
`member4_enable_macie` are set to `true` by default so all Member 4 assessment components
are included in the Terraform plan. Config rule evaluations, Inspector scans, and Macie
analysis can incur charges. An authorized AWS account owner must review current pricing,
regional availability, permissions, and account settings before running `terraform apply`.

## What is not automatically completed

- Trusted Advisor is a console/API assessment and can depend on the AWS Support plan;
  this module does not claim to provision or run it.
- Compliance/vulnerability assessments and root-cause analysis require reviewing actual
  findings and recording evidence; resource creation alone is not an assessment.
- Remediation is documented as approval-based. No automatic change to production
  resources is configured by default.
- Athena named queries must be executed and their results reviewed separately.

See `docs/IMPLEMENTATION_STATUS.md` and the individual assessment guides.
