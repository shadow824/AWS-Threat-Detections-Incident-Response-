# Member 2 — Network Monitoring & Forensics

## Scope and shared state

This is a child module of Member 1's existing Terraform root. It has no backend or provider block. It inherits the root provider and uses the same S3 backend and Terraform state.

## First five Excel tasks

| Task | Terraform / operational implementation | Completion evidence |
|---|---|---|
| VPC Flow Logs | CloudWatch log group, least-purpose IAM role/policy, and VPC Flow Log; enabled when `member2_vpc_id` is set to the confirmed VPC ID | Terraform apply output, Flow Log status `ACTIVE`, and new CloudWatch log streams/events |
| ELB Access Logs | Private S3 destination, SSE-S3, public access block, bucket policy, versioning and lifecycle; the existing ALB must be configured with the documented `access_logs` block | ALB attributes show logging enabled; `ELBAccessLogTestFile` and then delivered log objects appear in the bucket |
| Network Traffic Monitoring | CloudWatch metric filter counts Flow Log records with `action = REJECT`; CloudWatch alarm monitors the five-minute count | Metric filter and alarm configuration, alarm history, and observed metric data |
| Suspicious Network Activities | Rejected-flow spikes become triage signals; threshold is configurable and must be tuned to baseline | Alarm history plus analyst validation and investigation notes; a rejected flow alone is not proof of malicious activity |
| Network Forensics | Logs Insights query set and evidence-collection workflow for real Flow Logs and ALB access logs | UTC timeline, relevant original log references, query/time range, findings, limitations, and evidence register |

## Inputs that cannot be guessed

- `member2_vpc_id` defaults to `null`. Set it in the root `terraform.tfvars` only after the team confirms the real VPC ID. Without it, VPC Flow Logs and their dependent metric filter/alarm are intentionally not created.
- The supplied root has no `aws_lb` resource. The S3 destination is ready, but ALB access logging is not active until the owner adds the block in `docs/ALB_ACCESS_LOGS.md` to the existing ALB resource. If the ALB belongs to another Terraform state/team, its owner must make the change.
- No VPC, ALB, EC2, subnets, or security groups are created by Member 2.

## Run from the existing root

```powershell
terraform fmt -recursive
terraform validate
terraform plan
```

Review the plan, resource ownership, and AWS pricing with the account owner before applying. Do not initialize a separate backend or migrate state.

## Cost and verification

CloudWatch Logs ingestion and storage, metric filters/alarms, and S3 storage/requests may incur charges. Defaults: 90-day Flow Logs retention and 365-day ALB object retention. Terraform creation alone does not prove log delivery; verify actual events and objects in AWS.
