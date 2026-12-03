# Playbook: Compromised EC2 Instance (Member 5)

## Scenario
GuardDuty reports a high severity finding on an EC2 instance, for example UnauthorizedAccess:EC2/SSHBruteForce or Backdoor:EC2/C&CActivity.B!DNS.

## 1. Detect
- GuardDuty publishes a finding with severity 7 or above to EventBridge.
- Rule ir-guardduty-ec2-high-severity triggers the Lambda ir-isolate-ec2.
- The finding also appears in Security Hub.

## 2. Analyze
- Open the finding in GuardDuty and note the instance ID, remote IP, port and time.
- Open the instance in Detective to see related activity.
- Check VPC Flow Logs and CloudTrail (Members 1 and 2) for the same time window.
- Record an incident timeline.

## 3. Contain (automated by ir-isolate-ec2)
- Replace the security groups on all network interfaces with ir-isolation-sg, which allows no traffic.
- Create EBS snapshots of the attached volumes as evidence.
- Tag the instance Quarantined=true.
- With DRY_RUN=true the Lambda only logs. Set the isolate_dry_run variable to false to enable real containment.

## 4. Eradicate
- Do not repair the instance in place. Keep it isolated until evidence is collected.
- Find the root cause (weak SSH credentials, exposed port, vulnerable software).
- Rotate any credentials found on the instance and review its IAM role.

## 5. Recover
- Launch a clean instance from a trusted image with the configuration fixed.
- Confirm in GuardDuty that no new findings appear.
- Terminate the isolated instance once the snapshots are kept according to policy.

## 6. Lessons learned
- Update this playbook, the detection baseline and the final IR report.