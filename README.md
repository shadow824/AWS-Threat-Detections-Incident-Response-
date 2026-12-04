# DEPI Team 5 — AWS Cloud Security Terraform Project

A shared Terraform root for the team's AWS security workstreams. All members use the same root configuration, AWS provider, S3 remote backend, and Terraform state. Member-specific components are implemented as child modules where practical.

## Shared foundation

- Terraform `>= 1.10`; AWS provider `~> 6.0`.
- Region: `us-east-1`.
- AWS CLI profile: `depi-team-5`.
- Remote state: S3 bucket `depi-team-5-tfstate`, key `project/terraform.tfstate`, with encryption and S3 lockfile enabled.
- Workspace: `default`.
- Do not run a member ZIP as a separate Terraform root against this backend. Run Terraform only from this project root.

## Integrated workstreams

### Member 1 — Audit Logs

Root-managed resources include the shared audit S3 bucket, CloudTrail management-event trail, CloudWatch Logs destination, AWS Config recorder/delivery channel, Athena workgroup, and Glue table `audit_logs.cloudtrail_events`. The existing audit Glue database is reused rather than recreated.

### Member 2 — Network Monitoring & Forensics

Child module: `member-2-network-monitoring-forensics/terraform/`.

The root owns the shared VPC/network foundation and ALB. Member 2's module manages VPC Flow Logs, CloudWatch log destination/permissions, rejected-flow metric/alarm, and the separate ALB access-log destination bucket. The ALB has a fixed HTTP 404 response only; no application, EC2 instance, or target group is invented.

### Member 3 — S3 Security & Data Analytics

Child module: `member-3-s3-security/terraform/`.

The module creates a dedicated S3 server-access-log destination bucket, evidence bucket with versioning/Object Lock, S3 access-log Glue database/table, saved Athena queries, and an optional IAM policy attachment. It reuses Member 1's CloudTrail trail, `audit_logs` database, and Athena workgroup. It does not create a second trail, workgroup, Config recorder, central audit bucket, or Flow Logs.

Member 3's default settings are conservative:
- `member3_monitored_buckets = []`: the existing Member 1 audit bucket and Member 2 ALB log bucket are automatically configured as sources; this list is only for additional approved source buckets.
- `member3_create_simulation_bucket = false`: no lab simulation bucket by default.
- `member3_enable_access_analyzer = false`: avoid conflict with an existing account-level analyzer.
- `cloudtrail_data_event_bucket_arns = []`: no object-level CloudTrail data events by default.

The module automatically configures S3 server access logging on the existing Member 1 audit bucket and Member 2 ALB log bucket, using the separate Member 3 destination bucket. Add only additional approved source bucket names to `member3_monitored_buckets`. Do not include the Member 3 log destination or any bucket whose logging is already managed elsewhere.

To enable object-level CloudTrail events, add exact S3 bucket/prefix ARNs to `cloudtrail_data_event_bucket_arns`, for example `arn:aws:s3:::bucket-name/`. This updates the existing Member 1 trail. CloudTrail data events may incur additional charges. For both mechanisms, configure the bucket in both variables; they are separate logging systems.

See `member-3-s3-security/README.md` and `member-3-s3-security/docs/INTEGRATION_STATUS.md` for module ownership and configuration. The S3 forensics/findings documents are historical lab artifacts, not proof of deployment in the current shared account.

## Prerequisites

- Terraform >= 1.10.
- AWS CLI v2 and the `depi-team-5` profile.
- The remote-state bucket must already exist and the profile must have permission to read/write the state object and S3 lock file.
- Appropriate IAM permissions for the resources being planned.

## Configure and deploy

Copy `terraform.tfvars.example` to `terraform.tfvars` and set only values that the team has reviewed. In particular, restrict `alb_ingress_cidr_ipv4` to an approved trusted CIDR rather than leaving broad public access unless explicitly required.

Run from the project root:

```bash
export AWS_PROFILE=depi-team-5
export AWS_DEFAULT_REGION=us-east-1
terraform init
terraform fmt -recursive
terraform validate
terraform plan -out=tfplan
```

Review the complete plan with the AWS account owner before applying. Confirm the workspace is `default`, the backend is the shared backend above, and the plan does not destroy or replace existing Member 1 or Member 2 resources. Apply only after that review:

```bash
terraform apply tfplan
```

Do not run `terraform apply` from inside a child-module directory or from the original Member 3 monolithic ZIP.

## Outputs and verification

Useful outputs include:

```bash
terraform output -raw audit_bucket_name
terraform output -raw cloudtrail_name
terraform output -raw athena_workgroup
terraform output member3_s3_security_handoff
```

Verify delivery rather than treating Terraform state membership as proof that logs are arriving. S3 server access logs are best-effort and can be delayed. CloudTrail data-event queries require the optional data-event selector to be configured for the relevant bucket ARN.

## Cost and retention notes

The stack can incur charges for the ALB, CloudWatch Logs, S3 storage/requests, CloudTrail data events, Athena scans, AWS Config, and optional Access Analyzer. The Member 3 evidence bucket uses Object Lock GOVERNANCE retention (7 days by default); locked objects may prevent deletion until retention expires. Review costs and retention with the AWS account owner before applying changes.

## Cleanup

Do not run `terraform destroy` unless the team explicitly approves deletion of shared resources and retained evidence. Object Lock retention and non-empty S3 buckets can prevent deletion.

## Member 4 — Security Assessment

Member 4 is integrated as `member-4-security-assessment/terraform` and reuses the
shared AWS Config recorder, CloudTrail Glue table, audit database, and Athena workgroup.
It does not create a duplicate recorder or any Member 5 detection/response resources.
The Config managed rules, Inspector, and Macie are opt-in via the `member4_*` variables;
all are disabled in the example tfvars until the account owner reviews cost and enables
only the approved services. See `member-4-security-assessment/README.md` and its
`docs/IMPLEMENTATION_STATUS.md` for task-by-task limitations.


## Member 5 — Detection & Response

The `member-5-detection-response/terraform` child module consumes the existing Member 1–4 handoff outputs. It adds event routing, a Lambda finding handler, a non-disruptive SSM incident-tagging runbook, optional GuardDuty/Security Hub/Detective resources, MITRE mapping, response playbooks, scenario templates, SOAR documentation, and the executive report template. See `member-5-detection-response/README.md` and `docs/DELIVERABLE_COVERAGE.md`. Account-level detection services default to disabled until the account owner reviews costs and confirms no existing account-level resources.


## Audit S3 change notifications

See `docs/AUDIT_S3_CHANGE_ALERTING.md` for SNS notifications and CloudWatch metric filters/alarms that monitor attempted changes to the centralized Audit S3 bucket.


### SNS recipient email
The `audit_alert_email` Terraform variable is required. Enter your own reachable
email when Terraform prompts, or set it in your local `terraform.tfvars` file
(copied from `terraform.tfvars.example`). Confirm the SNS subscription email
after apply. Do not commit a personal email address into the shared archive.
