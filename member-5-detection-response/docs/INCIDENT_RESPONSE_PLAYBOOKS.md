# Incident Response Playbooks

## 1. Suspected compromised EC2
1. Validate the GuardDuty/Security Hub finding and affected instance ID.
2. Correlate CloudTrail activity, VPC Flow Logs, ALB access logs, Inspector findings, and Config timeline.
3. Preserve timestamps and evidence references in the Member 3 evidence bucket using the approved collection process.
4. Add incident tags through the Member 5 SSM runbook (non-disruptive marker only).
5. A designated account owner/security lead decides whether to isolate the instance, snapshot volumes, rotate credentials, or rebuild. Record approval and impact before action.
6. Verify recovery and close with a timeline and lessons learned.

## 2. Suspected exposed IAM access key
1. Validate principal and key ID suffix using CloudTrail; do not copy secrets into reports.
2. Review API calls, source IPs, user agents, regions, and resource changes.
3. Preserve relevant CloudTrail evidence and record the exact time range.
4. Account owner revokes/deactivates the key and reviews sessions/roles; rotate dependent credentials through the approved process.
5. Review persistence, newly created users/keys/policies, and resource changes.
6. Document containment, recovery, and preventive controls.

## 3. S3 exposure or suspicious access
1. Use Member 3 public-bucket and access-pattern findings plus Macie context.
2. Verify bucket policy, ACL/public access block, object-level CloudTrail data events availability, and access-log evidence.
3. Preserve evidence in the designated Member 3 evidence bucket.
4. Account owner approves access restriction or credential changes; verify legitimate workloads still function.

## Automation boundary
The included Lambda/SSM workflow only marks implicated EC2 instances for investigation. It does not isolate, stop, terminate, modify security groups, disable keys, or delete data. Those actions require an authorized human decision and a separately reviewed change.
