# Playbook: Exposed IAM Access Keys (Member 5)

## Scenario
GuardDuty reports a high severity finding on an IAM access key, for example UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS, meaning the key is being used from outside AWS or from an unexpected location.

## 1. Detect
- GuardDuty publishes a finding with severity 7 or above and resource type AccessKey.
- Rule ir-guardduty-accesskey-high-severity triggers the Lambda ir-deactivate-key.
- The finding also appears in Security Hub.

## 2. Analyze
- From the finding, note the access key ID, user name, caller IP, API called and time.
- Query CloudTrail (Member 1, Athena) for everything this key did one hour before and after the finding.
- Look for new users, new keys, policy changes, disabled logging, S3 access and EC2 launches.
- Open the finding in Detective to see related activity.
- Record an incident timeline.

## 3. Contain (automated by ir-deactivate-key)
- Set the access key status to Inactive (the key is not deleted, so it can be reactivated if the alert was a false positive).
- Publish an alert to the SNS topic ir-alerts.
- With DRY_RUN=true the Lambda only logs. Set the iamkey_dry_run variable to false to enable real containment.
- The Lambda skips principals that are not IAM users. For temporary credentials of roles, revoke active sessions manually.

## 4. Eradicate
- Find how the key was exposed (public repository, logs, shared file, compromised workstation).
- Remove the exposed copies.
- Delete the deactivated key once the investigation is complete.
- Delete or reverse anything created with the key (users, keys, roles, instances, policies).

## 5. Recover
- Issue a new key only if it is still needed, and store it in a secrets manager.
- Enable MFA for the user and apply least privilege.
- Confirm in GuardDuty that no new findings appear for the user.

## 6. Lessons learned
- Update this playbook, the detection baseline and the final IR report.