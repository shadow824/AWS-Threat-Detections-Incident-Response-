# Security and compliance assessment workflow

## AWS Config

1. Confirm the shared recorder is enabled and the delivery channel is healthy.
2. Enable the Member 4 managed rules only after the account owner reviews evaluation costs.
3. Wait for AWS Config evaluations to finish.
4. Export rule name, resource ID, compliance state, evaluation time, and annotation.
5. Investigate each `NON_COMPLIANT` result before proposing a change.

## Inspector vulnerability review

1. Enable EC2 scanning only after cost approval.
2. Allow the service to complete its initial inventory and scan.
3. Review finding severity, affected package/resource, exploitability context, and remediation guidance.
4. Prioritize by severity and exposure; validate before closing a finding.

## Macie sensitive-data review

1. Enable Macie only after cost approval.
2. Review bucket inventory and public-access context.
3. Create narrowly scoped classification jobs only for approved buckets.
4. Treat sample findings as leads requiring validation; do not copy sensitive object contents into reports.

## Trusted Advisor

Trusted Advisor checks are reviewed from the AWS console or supported API for the account's
Support-plan eligibility. Record the check name, resource, status, recommendation, date,
and evidence reference. No Terraform resource in this module claims to enable Trusted Advisor.

## Root-cause analysis record

For every validated finding, record: finding ID, affected resource, detection source, first
observed time, relevant CloudTrail event IDs, business impact, contributing configuration,
root cause, corrective action, owner, approval, validation result, and closure time.

## Approval-based remediation

Do not automatically modify production resources from a compliance finding. Confirm the
resource and impact, prepare a least-privilege change, test it in a non-production scope,
obtain owner approval, apply through the shared Terraform workflow where possible, and
verify the result with a fresh Config evaluation.
