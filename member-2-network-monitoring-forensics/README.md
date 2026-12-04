# DEPI Team 5 — Member 2: VPC Network Monitoring & Forensics

This is a Terraform child module called by the existing Member 1 root. It intentionally has no backend or provider block and therefore uses the same S3 backend, workspace, provider profile, and Terraform state as the root.

## First five task coverage

1. **VPC Flow Logs:** creates a CloudWatch log group, IAM role/policy, and VPC Flow Log when `member2_vpc_id` is set to the real VPC ID.
2. **ELB Access Logs:** creates and secures the S3 destination and delivery policy. The existing ALB must also receive the `access_logs` block shown in `docs/ALB_ACCESS_LOGS.md`; the supplied root ZIP contains no `aws_lb` resource, so this module does not invent or create an ALB.
3. **Network Traffic Monitoring:** creates a CloudWatch metric filter for `REJECT` flow records and an alarm when Flow Logs are enabled.
4. **Suspicious Network Activities:** rejected-flow spikes raise an investigation signal. This is not proof of an attack; tune the threshold to the environment's normal traffic.
5. **Network Forensics:** includes CloudWatch Logs Insights queries and an evidence workflow in `docs/NETWORK_FORENSICS_QUERIES.md` and `docs/EVIDENCE_COLLECTION.md`. Use real collected logs; no sample findings are presented as real.

## Required team inputs

- Set `member2_vpc_id` in the root `terraform.tfvars` to the confirmed VPC ID. It is `null` by default intentionally, so Flow Logs and their dependent monitoring resources remain disabled until the correct VPC is known.
- Identify the existing ALB and its owning Terraform resource/state. Add the `access_logs` block to that existing `aws_lb` resource. Do not create a second ALB or modify an ALB managed by another state without its owner's approval.

## Apply workflow

Run only from the existing Member 1 root directory:

```powershell
terraform fmt -recursive
terraform validate
terraform plan
```

Review the plan and AWS costs with the account owner before applying. Do not run `terraform init -reconfigure`, state migration, `terraform destroy`, or a second standalone init for this module.

## Cost note

VPC Flow Logs delivered to CloudWatch Logs, CloudWatch metrics/alarms, and S3 storage/requests can incur charges. Retention defaults are 90 days for Flow Logs and 365 days for ALB logs.
