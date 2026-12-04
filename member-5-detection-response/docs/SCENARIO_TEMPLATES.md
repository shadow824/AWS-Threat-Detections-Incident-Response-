# Safe Incident Scenario Templates

These scenarios use synthetic findings or AWS sample findings only. Do not expose real access keys, deliberately weaken production controls, or run intrusive activity.

## Compromised EC2 scenario
- Input: a synthetic GuardDuty/Security Hub finding referencing a designated test instance.
- Expected: EventBridge invokes Lambda; Lambda starts the SSM runbook; the instance receives the three incident marker tags.
- Verify: EventBridge metrics, Lambda logs, SSM Automation execution status, and EC2 tags.
- Cleanup: remove only the test tags after evidence is captured.

## Exposed IAM access key scenario
- Input: a synthetic Security Hub/GuardDuty finding with a redacted test principal reference; do not create or publish a real exposed credential.
- Expected: finding is routed, logged, correlated with CloudTrail (if available), and documented in the investigation worksheet.
- Verify: EventBridge/Lambda logs and report fields. No key is disabled automatically by this module.

## Acceptance criteria
A scenario is complete only when the event is received, the correct resource/principal is identified, evidence is recorded, the expected safe action occurs (or the human approval gate is demonstrated), and the result is documented. Terraform apply alone is not scenario evidence.
