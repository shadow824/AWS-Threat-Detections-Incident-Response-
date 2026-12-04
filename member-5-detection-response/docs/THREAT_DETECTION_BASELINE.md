# Threat Detection Baseline

## Data sources reused
- Member 1: CloudTrail management events, CloudWatch audit log group, Athena `audit_logs` / `cloudtrail_events`.
- Member 2: VPC Flow Logs, rejected-flow alarm, ALB access-log bucket.
- Member 3: S3 server access-log bucket, evidence bucket, S3 Athena database/table.
- Member 4: AWS Config managed rule names, Inspector and Macie enablement/findings.

## Baseline signals
1. New or unusual IAM access-key and console activity; validate principal, source IP, user agent, and time window.
2. Changes to security groups, network ACLs, route tables, CloudTrail, Config, S3 public-access settings, and IAM policies.
3. GuardDuty severity and finding type; correlate with CloudTrail and VPC Flow Logs.
4. Security Hub control findings and repeated non-compliant Config resources.
5. Macie sensitive-data findings and unusual S3 access patterns from Member 3.
6. Inspector vulnerability findings prioritized by exploitability, exposure, and asset criticality.

## Triage requirements
Every incident record should include finding ID, first/last observed time, affected resource, account/region, principal (if known), source IP (if known), severity, confidence, supporting evidence, MITRE mapping, owner, decision, and closure reason.

This baseline defines what to monitor. It does not claim that any signal currently exists or that alerts have fired.
