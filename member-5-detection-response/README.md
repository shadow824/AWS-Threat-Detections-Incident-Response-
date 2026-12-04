# Member 5 — Detection & Response

This child module owns the Detection & Response workstream from the team tracker. It is called by the existing root and shares its provider, region, S3 backend, and Terraform state.

## Responsibilities covered

- GuardDuty detector (opt-in)
- Security Hub account + AWS Foundational Security Best Practices standard (opt-in)
- Detective behavior graph (opt-in)
- EventBridge routing for GuardDuty and Security Hub findings
- Security Hub custom action for investigation
- Lambda finding handler
- SSM Automation runbook that adds non-disruptive incident marker tags to identified EC2 instances
- Cross-member handoff metadata for Members 1–4
- MITRE ATT&CK baseline, playbooks, safe scenario templates, SOAR design, and executive report under `docs/`

## Safety and cost

GuardDuty, Security Hub, and Detective are enabled by default in this project. They are account-level and/or usage-based services. Before applying, the AWS account owner must review existing detectors/behavior graphs, current service status, pricing, permissions, and possible duplicate-resource conflicts. Enabling these flags in code does not itself activate the services; `terraform apply` is required. Do not apply from a student account without account-owner approval.

The automated response is deliberately non-destructive: it adds `SecurityIncident=Detected`, `ResponseStatus=NeedsHumanReview`, and `ManagedBy=member-5-detection-response` tags to an EC2 instance referenced by a finding. It does not stop, terminate, quarantine, alter security groups, rotate keys, or delete resources. Isolation and credential revocation remain human-approved playbook steps.

## Integration

The root passes Member 1 CloudTrail and CloudWatch references, Member 2 VPC/Flow Logs/alarm references, Member 3 S3 access-log and evidence bucket names, and Member 4 Config/Inspector/Macie references. The module does not create a second CloudTrail, Config recorder, VPC Flow Log, Athena workgroup, or S3 evidence bucket.

## Validation

Run `terraform fmt -recursive`, `terraform validate`, and `terraform plan` from the root. Inspect the plan for account-level service enablement and any existing GuardDuty/Security Hub/Detective resources before applying. After apply, verify findings and automation executions in the AWS Console; resource creation alone does not prove findings were generated or an incident was investigated.


## Security Hub activation status

Security Hub is intentionally disabled by default (`enable_security_hub = false`)
because the account's FSBP subscription remained `PENDING` despite extended
Terraform create timeouts, and the Security Hub custom action was rejected
because the account was not subscribed to Security Hub CSPM. See
`docs/SECURITYHUB_FSBP_PENDING_NOTE.md` for the deployment note and re-enable
criteria. Do not report Security Hub/FSBP as operational until AWS confirms
the subscription is `READY`.
